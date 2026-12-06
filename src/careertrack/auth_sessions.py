"""Persistent login transactions/sessions. Only opaque random identifiers leave server."""

import hashlib
import hmac
import json
import re
import secrets
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy.dialects.postgresql import insert

from .auth_provider import AuthUnavailable
from .authorization import Authorization
from .database import Database
from .identity import AuthContext, IdentityDenied, IdentityService
from .security_models import AuthRateLimit, LoginTransaction, ServerSession


class CSRFDenied(Exception):
    pass


class RateLimited(Exception):
    pass


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise IdentityDenied()
    return hashlib.sha256(value.encode()).hexdigest()


def random_secret():
    return secrets.token_urlsafe(32)


class SecurityStore:
    def __init__(self, url, keys, rate_secret):
        self.database = Database(url)
        self.cipher = MultiFernet([Fernet(key.encode()) for key in keys])
        self.rate_secret = rate_secret.encode()

    def seal(self, values):
        return self.cipher.encrypt(json.dumps(values, separators=(",", ":")).encode()).decode()

    def open(self, ciphertext):
        try:
            value = json.loads(self.cipher.decrypt(ciphertext.encode()))
            if not isinstance(value, dict):
                raise IdentityDenied()
            return value
        except (InvalidToken, ValueError, TypeError):
            raise IdentityDenied() from None

    def check_role(self):
        with self.database.engine.connect() as c:
            unsafe = c.execute(
                sa.text("""
                SELECT current_user <> 'ct_session' OR r.rolsuper OR r.rolbypassrls
                    OR r.rolcreaterole OR r.rolcreatedb
                    OR EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
                    OR EXISTS(SELECT 1 FROM pg_namespace n
                        WHERE n.nspname='careertrack_security' AND n.nspowner=r.oid)
                    OR EXISTS(SELECT 1 FROM pg_tables t
                        WHERE t.schemaname='careertrack_security' AND t.tableowner=current_user)
                    OR has_schema_privilege(current_user, 'careertrack', 'USAGE')
                FROM pg_roles r WHERE r.rolname=current_user
            """)
            ).scalar_one()
            if unsafe:
                raise RuntimeError("Papel de sessão não permitido.")
            for name in ("login_transactions", "server_sessions", "auth_rate_limits"):
                if (
                    c.execute(
                        sa.text("SELECT to_regclass(:name)"),
                        {"name": "careertrack_security." + name},
                    ).scalar_one()
                    is None
                ):
                    raise RuntimeError("Schema de autenticação indisponível.")

    def rate(self, scope, client, limit):
        key = hmac.new(
            self.rate_secret, (scope + ":" + client).encode(), hashlib.sha256
        ).hexdigest()
        bucket = int(datetime.now(UTC).timestamp()) // 600
        with self.database.transaction() as session:
            query = insert(AuthRateLimit).values(key_hash=key, bucket=bucket, hits=1)
            hits = session.scalar(
                query.on_conflict_do_update(
                    index_elements=[AuthRateLimit.key_hash, AuthRateLimit.bucket],
                    set_={"hits": AuthRateLimit.hits + 1},
                ).returning(AuthRateLimit.hits)
            )
            session.execute(sa.delete(AuthRateLimit).where(AuthRateLimit.bucket < bucket - 143))
        if hits > limit:
            raise RateLimited()

    def prepare(self, client):
        self.rate("prepare", client, 60)
        handle, csrf = random_secret(), random_secret()
        now = datetime.now(UTC)
        with self.database.transaction() as session:
            session.execute(sa.delete(LoginTransaction).where(LoginTransaction.expires_at < now))
            session.execute(sa.delete(ServerSession).where(ServerSession.absolute_expires_at < now))
            session.add(
                LoginTransaction(
                    handle_hash=digest(handle),
                    sealed=self.seal({"csrf": csrf, "stage": "prepared"}),
                    expires_at=now + timedelta(minutes=10),
                )
            )
        return handle, csrf

    def start(self, handle, csrf, provider, client):
        self.rate("start", client, 10)
        with self.database.transaction() as session:
            row = session.get(LoginTransaction, digest(handle), with_for_update=True)
            if row is None or row.consumed_at or row.expires_at <= datetime.now(UTC):
                raise IdentityDenied()
            data = self.open(row.sealed)
            if not isinstance(csrf, str) or not hmac.compare_digest(data.get("csrf", ""), csrf):
                raise CSRFDenied()
            if data.get("stage") != "prepared":
                raise IdentityDenied()
            url, verifier = provider.start()
            row.sealed = self.seal({"stage": "started", "verifier": verifier})
        return url

    def consume(self, handle, client):
        self.rate("callback", client, 20)
        # Commit one-use state BEFORE network exchange; concurrent/replayed callback denied.
        with self.database.transaction() as session:
            row = session.get(LoginTransaction, digest(handle), with_for_update=True)
            if row is None or row.consumed_at or row.expires_at <= datetime.now(UTC):
                raise IdentityDenied()
            data = self.open(row.sealed)
            if data.get("stage") != "started" or not data.get("verifier"):
                raise IdentityDenied()
            row.consumed_at = datetime.now(UTC)
            row.sealed = self.seal({})
        return data["verifier"]


class AuthSessions:
    def __init__(self, store, database, provider, verifier, issuer):
        self.store = store
        self.provider = provider
        self.verifier = verifier
        self.identity = IdentityService(database, verifier, expected_issuer=issuer)
        self.authorization = Authorization(database, issuer)

    def callback(self, handle, code, client, *, error=False, previous_sid=None):
        pkce = self.store.consume(handle, client)
        if error or not isinstance(code, str) or not 1 <= len(code) <= 4096:
            raise IdentityDenied()
        tokens = self.provider.exchange(code, pkce)
        context = self.identity.authenticate(tokens["access"])
        sid, csrf = random_secret(), random_secret()
        now = datetime.now(UTC)
        tokens.update(
            csrf=csrf,
            session_id=str(context.provider_session_id),
            expires=context.verified_until.timestamp(),
            authenticated_at=now.timestamp(),
        )
        with self.store.database.transaction() as session:
            if previous_sid:
                try:
                    old = session.get(ServerSession, digest(previous_sid), with_for_update=True)
                except IdentityDenied:
                    old = None
                if old is not None:
                    old.revoked_at = now
                    old.sealed = self.store.seal({})
            session.add(
                ServerSession(
                    sid_hash=digest(sid),
                    owner_id=context.user_id,
                    sealed=self.store.seal(tokens),
                    created_at=now,
                    last_seen_at=now,
                    absolute_expires_at=now + timedelta(hours=8),
                )
            )
        return sid

    def resolve(self, sid):
        failure = None
        result = None
        now = datetime.now(UTC)
        with self.store.database.transaction() as session:
            row = session.get(ServerSession, digest(sid), with_for_update=True)
            if row is None or row.revoked_at:
                raise IdentityDenied()
            try:
                if (
                    row.absolute_expires_at <= now
                    or row.last_seen_at + timedelta(minutes=30) <= now
                ):
                    raise IdentityDenied()
                tokens = self.store.open(row.sealed)
                if tokens["expires"] <= now.timestamp() + 30:
                    fresh = self.provider.refresh(tokens["refresh"])
                    tokens.update(fresh)
                identity = self.verifier.verify(tokens["access"])
                if (
                    identity.subject != row.owner_id
                    or str(identity.provider_session_id) != tokens["session_id"]
                ):
                    raise IdentityDenied()
                context = AuthContext(
                    identity.subject,
                    identity.issuer,
                    identity.subject,
                    identity.provider_session_id,
                    identity.expires_at,
                    datetime.fromtimestamp(
                        tokens.get("authenticated_at", row.created_at.timestamp()), UTC
                    ),
                )
                with self.authorization.transaction(context):
                    pass  # Fresh binding/profile active check, not provision/recreation.
                tokens["expires"] = identity.expires_at.timestamp()
                row.last_seen_at = now
                row.sealed = self.store.seal(tokens)  # Also writes under newest encryption key.
                result = (context, tokens["csrf"])
            except AuthUnavailable as error:
                failure = error  # Deny this request, preserve record; no stale JWKS acceptance.
            except (IdentityDenied, KeyError, TypeError, ValueError):
                row.revoked_at = now
                row.sealed = self.store.seal({})
                failure = IdentityDenied()
        if failure:
            raise failure
        return result

    def logout(self, sid, csrf):
        with self.store.database.transaction() as session:
            row = session.get(ServerSession, digest(sid), with_for_update=True)
            if row is None or row.revoked_at:
                raise IdentityDenied()
            tokens = self.store.open(row.sealed)
            if not isinstance(csrf, str) or not hmac.compare_digest(tokens.get("csrf", ""), csrf):
                raise CSRFDenied()
            row.revoked_at = datetime.now(UTC)
            row.sealed = self.store.seal({})
            access = tokens.get("access")
        # Local revocation already committed, even if provider signout fails.
        return self.provider.logout(access) if access else False

    def revoke_owner(self, context):
        # Context comes from the verified session, never a browser owner argument.
        if type(context) is not AuthContext:
            raise IdentityDenied()
        with self.store.database.transaction() as session:
            session.execute(
                sa.update(ServerSession)
                .where(ServerSession.owner_id == context.user_id)
                .values(revoked_at=datetime.now(UTC), sealed=self.store.seal({}))
            )
