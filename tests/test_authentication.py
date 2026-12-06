"""Real ES256 cryptography + disposable PostgreSQL; external OAuth provider SIMULATED."""

import base64
import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from uuid import UUID, uuid4

import jwt
import pytest
import sqlalchemy as sa
from conftest import FIXTURE_OWNER, set_owner
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy.exc import DBAPIError

from careertrack import create_app
from careertrack.auth_provider import AuthUnavailable, JWTVerifier, SupabaseProvider
from careertrack.auth_sessions import CSRFDenied, IdentityDenied, digest, random_secret
from careertrack.auth_web import install_auth
from careertrack.authorization import ResourceUnavailable
from careertrack.config import ConfigurationError, load_config
from careertrack.models import Application, ApplicationEvent, AppUser, UserPreference
from careertrack.security_models import LoginTransaction, ServerSession

BASE = "https://synthetic.example.invalid"
ISSUER = BASE + "/auth/v1"
ORIGIN = "http://127.0.0.1:5000"
CLIENT_BASE = ORIGIN


def claims(**changes):
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": "authenticated",
        "iat": now - 1,
        "exp": now + 600,
        "sub": str(uuid4()),
        "session_id": str(uuid4()),
        "role": "authenticated",
        "is_anonymous": False,
    } | changes


@pytest.fixture
def crypto(monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    public = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    public.update(kid="synthetic-key-1", alg="ES256", use="sig")
    verifier = JWTVerifier(ISSUER, "authenticated", ISSUER + "/.well-known/jwks.json")
    payload = {"keys": [public]}
    calls = []

    def fetch():
        calls.append(True)
        verifier.jwks.jwk_set_cache.put(payload)
        verifier.jwks._last_successful_fetch = time.monotonic()
        return payload

    monkeypatch.setattr(verifier.jwks, "fetch_data", fetch)

    def sign(values=None, **kwargs):
        return jwt.encode(
            values or claims(), key, algorithm="ES256", headers={"kid": "synthetic-key-1"} | kwargs
        )

    return type(
        "Crypto",
        (),
        {
            "key": key,
            "payload": payload,
            "calls": calls,
            "verifier": verifier,
            "sign": staticmethod(sign),
        },
    )


class SimulatedProvider:
    def __init__(self, crypto):
        self.crypto = crypto
        self.identity = claims()
        self.issued = {}
        self.refresh_calls = 0
        self.fail_refresh = False
        self.fail_logout = False
        self.actual_sdk = SupabaseProvider(
            BASE, "sb_publishable_SYNTHETIC_PLACEHOLDER", ORIGIN + "/auth/callback"
        )

    def start(self):
        url, verifier = self.actual_sdk.start()
        self.issued[verifier] = dict(self.identity)
        return url, verifier

    def exchange(self, code, verifier):
        if code != "synthetic-code" or verifier not in self.issued:
            raise IdentityDenied()
        return {
            "access": self.crypto.sign(self.issued.pop(verifier)),
            "refresh": "synthetic-refresh",
        }

    def refresh(self, refresh):
        self.refresh_calls += 1
        if self.fail_refresh or refresh != "synthetic-refresh":
            raise IdentityDenied()
        return {"access": self.crypto.sign(self.identity), "refresh": "synthetic-refresh"}

    def logout(self, token):
        return not self.fail_logout


@pytest.fixture
def web(postgres, session, crypto):
    provider = SimulatedProvider(crypto)
    set_owner(session, UUID(provider.identity["sub"]))
    app = create_app("testing", {"DATABASE_URL": postgres.runtime_url})
    settings = {
        "DATABASE_URL": postgres.runtime_url,
        "SECRET_KEY": "synthetic-test-secret-" * 3,
        "AUTH_ENABLED": True,
        "SUPABASE_URL": BASE,
        "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_SYNTHETIC_PLACEHOLDER",
        "AUTH_ISSUER": ISSUER,
        "AUTH_JWKS_URL": ISSUER + "/.well-known/jwks.json",
        "AUTH_CALLBACK_URL": ORIGIN + "/auth/callback",
        "SESSION_DATABASE_URL": postgres.security_url,
        "SESSION_ENCRYPTION_KEYS": Fernet.generate_key().decode(),
    }
    app.config.update(load_config("testing", settings))
    auth = install_auth(
        app, app.extensions["careertrack_db"], provider=provider, verifier=crypto.verifier
    )
    try:
        yield app, auth, provider
    finally:
        with postgres.security.begin() as c:
            c.execute(sa.text("DELETE FROM careertrack_security.server_sessions"))
            c.execute(sa.text("DELETE FROM careertrack_security.login_transactions"))
            c.execute(sa.text("DELETE FROM careertrack_security.auth_rate_limits"))
        auth.store.database.dispose()
        app.extensions["careertrack_db"].dispose()


def start(client):
    response = client.get("/", base_url=CLIENT_BASE)
    csrf = re.search(r'name="csrf" value="([^"]+)"', response.text).group(1)
    response = client.post(
        "/auth/login", base_url=CLIENT_BASE, data={"csrf": csrf}, headers={"Origin": ORIGIN}
    )
    assert response.status_code == 303
    csp = response.headers["Content-Security-Policy"]
    assert BASE in csp and "https://github.com" in csp and "attacker.invalid" not in csp
    return response


def login(client):
    start(client)
    response = client.get("/auth/callback?code=synthetic-code", base_url=CLIENT_BASE)
    assert response.status_code == 303 and response.location == "/"
    assert client.get_cookie("ct_session", domain="127.0.0.1") is not None
    context, _ = client.application.extensions["careertrack_auth"].resolve(sid(client))
    FIXTURE_OWNER.set(context.user_id)
    return response


def sid(client):
    return client.get_cookie("ct_session", domain="127.0.0.1").value


def test_j01_signature_and_claims(crypto):
    values = claims()
    identity = crypto.verifier.verify(crypto.sign(values))
    assert str(identity.subject) == values["sub"]
    assert identity.issuer == ISSUER
    crypto.verifier.verify(crypto.sign(values))
    assert len(crypto.calls) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"iss": "https://attacker.invalid/auth/v1"},
        {"aud": "other"},
        {"exp": 100},
        {"iat": int(time.time()) + 3600},
        {"nbf": int(time.time()) + 3600},
        {"sub": "not-a-uuid"},
        {"sub": str(__import__("uuid").UUID(int=0))},
        {"session_id": "invalid"},
        {"role": "service_role"},
        {"is_anonymous": True},
        {"exp": str(int(time.time()) + 600)},
        {"iat": True},
        {"nbf": "1"},
    ],
)
def test_j02_invalid_claims(crypto, change):
    with pytest.raises(IdentityDenied):
        crypto.verifier.verify(crypto.sign(claims(**change)))


@pytest.mark.parametrize(
    "missing", ["iss", "aud", "exp", "iat", "sub", "session_id", "role", "is_anonymous"]
)
def test_j03_missing_required_claim(crypto, missing):
    values = claims()
    values.pop(missing)
    with pytest.raises(IdentityDenied):
        crypto.verifier.verify(crypto.sign(values))


@pytest.mark.parametrize("algorithm", ["HS256", "none"])
def test_j04_no_legacy_or_unsigned_fallback(crypto, algorithm):
    token = jwt.encode(
        claims(),
        "synthetic-secret-for-HS256-only" * 2 if algorithm == "HS256" else None,
        algorithm=algorithm,
        headers={"kid": "synthetic-key-1"},
    )
    with pytest.raises(IdentityDenied):
        crypto.verifier.verify(token)
    assert not crypto.calls


def test_j05_wrong_signature_and_unknown_kid(crypto):
    token = jwt.encode(
        claims(),
        ec.generate_private_key(ec.SECP256R1()),
        algorithm="ES256",
        headers={"kid": "synthetic-key-1"},
    )
    with pytest.raises(IdentityDenied):
        crypto.verifier.verify(token)
    with pytest.raises(IdentityDenied):
        crypto.verifier.verify(crypto.sign(kid="not-in-jwks"))
    assert len(crypto.calls) == 1  # Unknown-kid storm is limited by refresh cooldown.


def test_j06_rotation_and_cache_expiry_fail_closed(crypto, monkeypatch):
    crypto.verifier.verify(crypto.sign())
    second = ec.generate_private_key(ec.SECP256R1())
    public = jwt.algorithms.ECAlgorithm.to_jwk(second.public_key(), as_dict=True)
    public.update(kid="rotated-key", alg="ES256", use="sig")
    crypto.payload["keys"] = [public]
    crypto.verifier.jwks._last_successful_fetch -= 31
    token = jwt.encode(claims(), second, algorithm="ES256", headers={"kid": "rotated-key"})
    crypto.verifier.verify(token)
    assert len(crypto.calls) == 2
    crypto.verifier.jwks.jwk_set_cache.put(None)

    def offline():
        raise jwt.PyJWKClientConnectionError("synthetic unavailable")

    monkeypatch.setattr(crypto.verifier.jwks, "fetch_data", offline)
    with pytest.raises(AuthUnavailable):
        crypto.verifier.verify(token)


def test_o01_sdk_pkce_and_expected_web_flow(web, session):
    app, auth, provider = web
    client = app.test_client()
    response = start(client)
    from urllib.parse import parse_qs, urlsplit

    query = parse_qs(urlsplit(response.location).query)
    verifier = next(iter(provider.issued))
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    assert query["code_challenge"] == [challenge]
    assert query["code_challenge_method"] == ["s256"]
    assert query["redirect_to"] == [ORIGIN + "/auth/callback"]
    assert query["provider"] == ["github"] and "scopes" not in query
    response = client.get("/auth/callback?code=synthetic-code", base_url=CLIENT_BASE)
    assert response.status_code == 303
    set_owner(session, UUID(provider.identity["sub"]))
    status = client.get("/auth/status", base_url=CLIENT_BASE).json
    assert status["authenticated"] and status["profile_active"] and status["preferences_ready"]
    assert "sub" not in status and "access" not in status
    assert session.scalar(sa.select(sa.func.count()).select_from(AppUser)) == 1
    assert session.scalar(sa.select(sa.func.count()).select_from(UserPreference)) == 1
    cookies = " ".join(response.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in cookies and "SameSite=Lax" in cookies
    assert "synthetic-refresh" not in cookies and "eyJ" not in cookies


@pytest.mark.parametrize(
    "failure",
    [
        "missing-state",
        "wrong-state",
        "expired-state",
        "pkce",
        "cancel",
        "bad-code",
        "duplicate-code",
    ],
)
def test_o02_invalid_callback_never_provisions(web, session, failure):
    app, auth, provider = web
    client = app.test_client()
    start(client)
    handle = client.get_cookie("ct_login", domain="127.0.0.1").value
    path = "/auth/callback?code=synthetic-code"
    if failure == "missing-state":
        client.delete_cookie("ct_login", domain="127.0.0.1")
    elif failure == "wrong-state":
        client.set_cookie("ct_login", random_secret(), domain="127.0.0.1")
    elif failure in {"expired-state", "pkce"}:
        with auth.store.database.transaction() as s:
            row = s.get(LoginTransaction, digest(handle))
            if failure == "expired-state":
                row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
            else:
                row.sealed = auth.store.seal({"stage": "started", "verifier": "wrong-pkce"})
    elif failure == "cancel":
        path = "/auth/callback?error=access_denied&error_description=DO_NOT_REFLECT"
    elif failure == "bad-code":
        path = "/auth/callback?code=invalid-code"
    elif failure == "duplicate-code":
        path += "&code=other"
    response = client.get(path, base_url=CLIENT_BASE)
    assert response.status_code == 303 and response.location == "/auth/error"
    assert client.get_cookie("ct_session", domain="127.0.0.1") is None
    assert session.scalar(sa.select(sa.func.count()).select_from(AppUser)) == 0
    assert "DO_NOT_REFLECT" not in response.text


def test_o03_replay_and_fixation(web):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    old_sid = sid(client)
    old_context, _ = auth.resolve(old_sid)
    handle, csrf = auth.store.prepare("synthetic-client")
    client.set_cookie("ct_login", handle, domain="127.0.0.1")
    response = client.post(
        "/auth/login", base_url=CLIENT_BASE, data={"csrf": csrf}, headers={"Origin": ORIGIN}
    )
    assert response.status_code == 303
    client.get("/auth/callback?code=synthetic-code", base_url=CLIENT_BASE)
    assert sid(client) != old_sid
    with pytest.raises(IdentityDenied):
        auth.resolve(old_sid)
    client.set_cookie("ct_login", handle, domain="127.0.0.1")
    response = client.get("/auth/callback?code=synthetic-code", base_url=CLIENT_BASE)
    assert response.location == "/auth/error"
    assert auth.resolve(sid(client))[0].user_id == old_context.user_id


@pytest.mark.parametrize(
    "form,origin,path",
    [
        ({"csrf": "bad"}, ORIGIN, "/auth/login"),
        ({}, ORIGIN, "/auth/login"),
        ({"csrf": "ignored"}, "https://attacker.invalid", "/auth/login"),
        ({"csrf": "ignored", "owner_id": "third-party"}, ORIGIN, "/auth/login"),
        ({"csrf": "ignored"}, ORIGIN, "/auth/login?next=https://attacker.invalid"),
    ],
)
def test_o04_csrf_and_open_redirect_negatives(web, form, origin, path):
    app, _, _ = web
    client = app.test_client()
    client.get("/", base_url=CLIENT_BASE)
    response = client.post(path, base_url=CLIENT_BASE, data=form, headers={"Origin": origin})
    assert response.status_code in {401, 403}
    assert "Location" not in response.headers


def test_s01_persisted_encrypted_and_logout_failure(web, postgres):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    cookie_sid = sid(client)
    context, csrf = auth.resolve(cookie_sid)
    with postgres.security.connect() as c:
        row = c.execute(sa.select(ServerSession)).mappings().one()
        assert cookie_sid not in str(row)
        assert "synthetic-refresh" not in row["sealed"] and "eyJ" not in row["sealed"]
    with pytest.raises(CSRFDenied):
        auth.logout(cookie_sid, "bad")
    provider.fail_logout = True
    assert auth.logout(cookie_sid, csrf) is False
    with pytest.raises(IdentityDenied):
        auth.resolve(cookie_sid)
    with postgres.security.connect() as c:
        assert auth.store.open(c.execute(sa.select(ServerSession.sealed)).scalar_one()) == {}


@pytest.mark.parametrize(
    "kind", ["idle", "absolute", "revoked", "blocked", "deletion_pending", "missing-profile"]
)
def test_s02_expiry_revocation_and_account_state(web, session, kind):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    cookie_sid = sid(client)
    context, _ = auth.resolve(cookie_sid)
    if kind in {"blocked", "deletion_pending", "missing-profile"}:
        row = session.get(AppUser, context.user_id)
        if kind == "missing-profile":
            with session.info["cardinality_audit_engine"].begin() as c:
                c.execute(sa.delete(AppUser).where(AppUser.id == context.user_id))
            session.expire_all()
        else:
            row.state = kind
            session.commit()
    else:
        with auth.store.database.transaction() as s:
            row = s.get(ServerSession, digest(cookie_sid))
            if kind == "idle":
                row.last_seen_at -= timedelta(minutes=31)
            if kind == "absolute":
                row.absolute_expires_at = datetime.now(UTC) - timedelta(seconds=1)
            if kind == "revoked":
                row.revoked_at = datetime.now(UTC)
    assert client.get("/auth/status", base_url=CLIENT_BASE).status_code == 401


def test_s03_refresh_serialized_and_absolute_limit_preserved(web):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    cookie_sid = sid(client)
    with auth.store.database.transaction() as s:
        row = s.get(ServerSession, digest(cookie_sid))
        absolute = row.absolute_expires_at
        data = auth.store.open(row.sealed)
        data["expires"] = 0
        row.sealed = auth.store.seal(data)
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert len(list(executor.map(lambda _: auth.resolve(cookie_sid), range(2)))) == 2
    assert provider.refresh_calls == 1
    with auth.store.database.transaction() as s:
        assert s.get(ServerSession, digest(cookie_sid)).absolute_expires_at == absolute


def test_s04_refresh_rejection_or_identity_swap_revokes(web):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    cookie_sid = sid(client)
    with auth.store.database.transaction() as s:
        row = s.get(ServerSession, digest(cookie_sid))
        data = auth.store.open(row.sealed)
        data["expires"] = 0
        row.sealed = auth.store.seal(data)
    provider.identity = claims()  # Different subject/session even though signature is valid.
    with pytest.raises(IdentityDenied):
        auth.resolve(cookie_sid)
    assert provider.refresh_calls == 1


def test_s05_refresh_unavailable_and_logout_csrf(web):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    cookie_sid = sid(client)
    assert client.get("/auth/logout", base_url=CLIENT_BASE).status_code == 405
    assert (
        client.post(
            "/auth/logout", base_url=CLIENT_BASE, data={"csrf": "bad"}, headers={"Origin": ORIGIN}
        ).status_code
        == 403
    )
    with auth.store.database.transaction() as s:
        row = s.get(ServerSession, digest(cookie_sid))
        data = auth.store.open(row.sealed)
        data["expires"] = 0
        row.sealed = auth.store.seal(data)
    provider.fail_refresh = True
    with pytest.raises(IdentityDenied):
        auth.resolve(cookie_sid)


def test_s06_no_tokens_or_codes_in_logs(web, caplog):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    client.get("/auth/status", base_url=CLIENT_BASE)
    text = caplog.text
    assert "synthetic-code" not in text and "synthetic-refresh" not in text and "eyJ" not in text
    assert (
        client.get("/auth/status", base_url=CLIENT_BASE).headers["Referrer-Policy"] == "no-referrer"
    )


def test_s07_security_role_boundaries(web, postgres):
    for engine, sql in [
        (postgres.security, "SELECT * FROM careertrack.app_users"),
        (postgres.runtime, "SELECT * FROM careertrack_security.server_sessions"),
    ]:
        with pytest.raises(DBAPIError):
            with engine.begin() as c:
                c.execute(sa.text(sql))


def test_a01_default_deny_and_private_blueprint(web):
    app, auth, provider = web
    client = app.test_client()
    assert client.get("/auth/profile", base_url=CLIENT_BASE).status_code == 401
    assert client.get("/auth/status", base_url=CLIENT_BASE).status_code == 401
    for context in [None, {}, "owner-from-browser"]:
        with pytest.raises(IdentityDenied):
            with auth.authorization.transaction(context):
                pass


def test_a02_two_owners_read_edit_delete_aggregate_preferences_events(web, session):
    app, auth, provider = web
    ca, cb = app.test_client(), app.test_client()
    login(ca)
    a, _ = auth.resolve(sid(ca))
    provider.identity = claims()
    login(cb)
    b, _ = auth.resolve(sid(cb))
    rows = [
        Application(
            owner_id=c.user_id, company="Synthetic", role="Demo", application_date=date(2026, 1, 1)
        )
        for c in (a, b)
    ]
    for row in rows:
        set_owner(session, row.owner_id)
        session.add(row)
        session.commit()
    for row in rows:
        set_owner(session, row.owner_id)
        session.add(
            ApplicationEvent(
                application_id=row.id,
                owner_id=row.owner_id,
                event_type="response",
                notes="Synthetic",
            )
        )
        session.commit()
    with auth.authorization.transaction(a) as owned:
        assert [r.id for r in owned.rows(Application)] == [rows[0].id]
        assert owned.application_count() == 1
        assert len(owned.rows(ApplicationEvent)) == 1
        assert owned.get(AppUser, a.user_id).state == "active"
        assert owned.get(UserPreference, a.user_id).campaign_goal == 80
        owned.edit(Application, rows[0].id, {"notes": "Own edit"})
        owned.edit(UserPreference, a.user_id, {"campaign_goal": 90})
        for model, resource in [
            (AppUser, b.user_id),
            (UserPreference, b.user_id),
            (Application, rows[1].id),
        ]:
            with pytest.raises(ResourceUnavailable):
                owned.get(model, resource)
        with pytest.raises(ResourceUnavailable):
            owned.edit(Application, rows[1].id, {"notes": "attack"})
        with pytest.raises(ResourceUnavailable):
            owned.edit(Application, rows[0].id, {"owner_id": b.user_id})
        with pytest.raises(ResourceUnavailable):
            owned.remove(Application, rows[1].id)
        with pytest.raises(ResourceUnavailable):
            owned.get(Application, "malformed")
        with pytest.raises(ResourceUnavailable):
            owned.rows(ServerSession)
    set_owner(session, b.user_id)
    session.expire_all()
    assert session.get(Application, rows[1].id).notes is None
    with auth.authorization.transaction(b) as owned:
        assert owned.application_count() == 1
        owned.remove(Application, rows[1].id)
    with auth.authorization.transaction(a) as owned:
        assert len(owned.rows(ApplicationEvent)) == 1
    with auth.authorization.database.engine.connect() as c:
        assert c.execute(sa.text("SELECT current_setting('app.user_id', true)")).scalar_one() in (
            None,
            "",
        )
    with pytest.raises(RuntimeError):
        with auth.authorization.transaction(a):
            raise RuntimeError("Synthetic rollback")
    with auth.authorization.database.engine.connect() as c:
        assert c.execute(sa.text("SELECT current_setting('app.user_id', true)")).scalar_one() in (
            None,
            "",
        )


def test_a03_no_stale_or_rebound_context(web):
    app, auth, _ = web
    client = app.test_client()
    login(client)
    a, _ = auth.resolve(sid(client))
    for invalid in [
        replace(a, verified_until=datetime.now(UTC) - timedelta(seconds=1)),
        replace(a, verified_until=None),
        replace(a, verified_until=datetime(2099, 1, 1)),
        replace(a, subject=uuid4()),
        replace(a, issuer="https://other.invalid/auth/v1"),
    ]:
        with pytest.raises(IdentityDenied):
            with auth.authorization.transaction(invalid):
                pass


@pytest.mark.parametrize(
    "change",
    [
        {"AUTH_ALGORITHM": "HS256"},
        {"AUTH_JWKS_URL": "https://attacker.invalid/jwks"},
        {"AUTH_CALLBACK_URL": "https://attacker.invalid/auth/callback"},
        {"SESSION_ENCRYPTION_KEYS": "not-a-key"},
        {"AUTH_AUDIENCE": "service_role"},
        {"SUPABASE_PUBLISHABLE_KEY": "service_role_secret"},
    ],
)
def test_cfg_auth_rejects_unsafe_settings(web, change):
    app, _, _ = web
    with pytest.raises(ConfigurationError):
        load_config("testing", dict(app.config) | change)


def test_s08_restart_encryption_rotation_and_cookie_secure(web):
    from cryptography.fernet import InvalidToken

    from careertrack.auth_sessions import AuthSessions, SecurityStore

    app, auth, provider = web
    client = app.test_client()
    app.config["SESSION_COOKIE_SECURE"] = True
    response = login(client)
    assert "Secure" in " ".join(response.headers.getlist("Set-Cookie"))
    original_keys = app.config["SESSION_ENCRYPTION_KEYS"]
    next_key = Fernet.generate_key().decode()
    store = SecurityStore(
        app.config["SESSION_DATABASE_URL"], [next_key] + original_keys, app.config["SECRET_KEY"]
    )
    try:
        restarted = AuthSessions(store, auth.identity.database, provider, auth.verifier, ISSUER)
        before, _ = auth.resolve(sid(client))
        after, _ = restarted.resolve(sid(client))
        assert before.user_id == after.user_id
        with store.database.transaction() as session:
            sealed = session.get(ServerSession, digest(sid(client))).sealed
            with pytest.raises(InvalidToken):
                Fernet(original_keys[0].encode()).decrypt(sealed.encode())
            assert store.open(sealed)["refresh"] == "synthetic-refresh"
    finally:
        store.database.dispose()


def test_s09_successful_web_logout_and_persistent_rate_limit(web):
    from careertrack.auth_sessions import RateLimited, SecurityStore

    app, auth, provider = web
    client = app.test_client()
    login(client)
    old_sid = sid(client)
    csrf = client.get("/auth/status", base_url=CLIENT_BASE).json["csrf"]
    response = client.post(
        "/auth/logout", base_url=CLIENT_BASE, data={"csrf": csrf}, headers={"Origin": ORIGIN}
    )
    assert response.status_code == 303 and response.location == "/"
    assert client.get_cookie("ct_session", domain="127.0.0.1") is None
    with pytest.raises(IdentityDenied):
        auth.resolve(old_sid)
    other = SecurityStore(
        app.config["SESSION_DATABASE_URL"],
        app.config["SESSION_ENCRYPTION_KEYS"],
        app.config["SECRET_KEY"],
    )
    try:
        auth.store.rate("test", "synthetic", 1)
        with pytest.raises(RateLimited):
            other.rate("test", "synthetic", 1)
    finally:
        other.database.dispose()


def test_a04_concurrent_owner_contexts_and_two_pool_connections(web, session):
    app, auth, provider = web
    aclient, bclient = app.test_client(), app.test_client()
    login(aclient)
    a, _ = auth.resolve(sid(aclient))
    provider.identity = claims()
    login(bclient)
    b, _ = auth.resolve(sid(bclient))

    def run(context):
        with auth.authorization.transaction(context) as scope:
            assert scope.get(AppUser, context.user_id).state == "active"
            return scope._session.scalar(sa.text("SELECT current_setting('app.user_id')"))

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert list(executor.map(run, [a, b])) == [str(a.user_id), str(b.user_id)]
    with (
        auth.authorization.database.engine.connect() as one,
        auth.authorization.database.engine.connect() as two,
    ):
        for connection in (one, two):
            assert connection.execute(
                sa.text("SELECT current_setting('app.user_id', true)")
            ).scalar_one() in (None, "")


def test_o05_official_sdk_exchange_refresh_without_shared_storage(monkeypatch):
    from contextlib import contextmanager

    import httpx
    from supabase_auth import SyncGoTrueClient

    provider = SupabaseProvider(
        BASE, "sb_publishable_SYNTHETIC_PLACEHOLDER", ORIGIN + "/auth/callback"
    )
    bodies = []

    def transport(request):
        body = json.loads(request.content)
        bodies.append((request.url.params.get("grant_type"), body))
        return httpx.Response(
            200,
            json={
                "access_token": "synthetic-access",
                "refresh_token": "synthetic-refresh",
                "expires_in": 600,
                "token_type": "bearer",
                "user": {
                    "id": str(uuid4()),
                    "aud": "authenticated",
                    "app_metadata": {},
                    "user_metadata": {},
                    "created_at": "2026-01-01T00:00:00Z",
                },
            },
        )

    @contextmanager
    def client(storage=None):
        with httpx.Client(transport=httpx.MockTransport(transport)) as http:
            yield SyncGoTrueClient(
                url=ISSUER,
                headers=provider.headers,
                auto_refresh_token=False,
                persist_session=False,
                flow_type="pkce",
                storage=storage,
                http_client=http,
            )

    monkeypatch.setattr(provider, "client", client)
    assert provider.exchange("synthetic-code", "synthetic-verifier")["access"] == "synthetic-access"
    assert provider.refresh("synthetic-refresh")["refresh"] == "synthetic-refresh"
    assert bodies == [
        ("pkce", {"auth_code": "synthetic-code", "code_verifier": "synthetic-verifier"}),
        ("refresh_token", {"refresh_token": "synthetic-refresh"}),
    ]


@pytest.mark.parametrize("origin", [None, "null"])
def test_o06_opaque_origin_needs_browser_same_origin_and_csrf(web, origin):
    app, _, _ = web
    client = app.test_client()
    page = client.get("/", base_url=CLIENT_BASE)
    assert page.headers["Referrer-Policy"] == "same-origin"
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    headers = {"Sec-Fetch-Site": "same-origin"}
    if origin is not None:
        headers["Origin"] = origin
    response = client.post(
        "/auth/login", base_url=CLIENT_BASE, data={"csrf": csrf}, headers=headers
    )
    assert response.status_code == 303
    fresh = app.test_client()
    fresh.get("/", base_url=CLIENT_BASE)
    response = fresh.post(
        "/auth/login", base_url=CLIENT_BASE, data={"csrf": "bad"}, headers=headers
    )
    assert response.status_code == 403
    headers["Sec-Fetch-Site"] = "cross-site"
    assert (
        fresh.post(
            "/auth/login", base_url=CLIENT_BASE, data={"csrf": csrf}, headers=headers
        ).status_code
        == 403
    )
