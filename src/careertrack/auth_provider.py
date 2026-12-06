"""Stateless official Auth SDK adapter and ES256-only verified JWT boundary."""

import re
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import UUID

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from jwt import PyJWKClient
from supabase_auth import SyncGoTrueClient
from supabase_auth._sync.storage import SyncMemoryStorage

from .identity import IdentityDenied, VerifiedIdentity


class AuthUnavailable(Exception):
    def __init__(self):
        super().__init__("Autenticação temporariamente indisponível.")


class JWTVerifier:
    def __init__(self, issuer, audience, jwks_url):
        self.issuer = issuer
        self.audience = audience
        # No unbounded individual-key cache; set TTL 5min, unknown-kid cooldown30s.
        self.jwks = PyJWKClient(
            jwks_url, lifespan=300, timeout=8, cache_keys=False, cooldown_duration=30
        )

    def verify(self, assertion):
        try:
            if not isinstance(assertion, str) or not 1 <= len(assertion) <= 16384:
                raise IdentityDenied()
            header = jwt.get_unverified_header(assertion)  # selector only, never trusted claims
            if (
                header.get("alg") != "ES256"
                or header.get("crit")
                or not isinstance(header.get("kid"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", header["kid"])
            ):
                raise IdentityDenied()
            key = self.jwks.get_signing_key(header["kid"])
            if (
                key.algorithm_name != "ES256"
                or not isinstance(key.key, EllipticCurvePublicKey)
                or key.key.curve.name != "secp256r1"
            ):
                raise IdentityDenied()
            claims = jwt.decode(
                assertion,
                key.key,
                algorithms=["ES256"],
                issuer=self.issuer,
                audience=self.audience,
                leeway=0,
                options={
                    "require": [
                        "iss",
                        "aud",
                        "exp",
                        "iat",
                        "sub",
                        "session_id",
                        "role",
                        "is_anonymous",
                    ]
                },
            )
            for name in ("exp", "iat", "nbf"):
                if name in claims and type(claims[name]) is not int:
                    raise IdentityDenied()
            if (
                claims["role"] != "authenticated"
                or claims["is_anonymous"] is not False
                or claims["exp"] <= claims["iat"]
            ):
                raise IdentityDenied()
            subject = UUID(claims["sub"])
            provider_session = UUID(claims["session_id"])
            if not subject.int or not provider_session.int:
                raise IdentityDenied()
            return VerifiedIdentity(
                self.issuer, subject, provider_session, datetime.fromtimestamp(claims["exp"], UTC)
            )
        except jwt.PyJWKClientConnectionError:
            raise AuthUnavailable() from None
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, OverflowError):
            raise IdentityDenied() from None


class SupabaseProvider:
    def __init__(self, base_url, publishable_key, callback_url):
        self.auth_url = base_url + "/auth/v1"
        self.headers = {"apikey": publishable_key}
        self.callback_url = callback_url

    @contextmanager
    def client(self, storage=None):
        # New client/storage per operation, never shared user/session state.
        with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as http:
            yield SyncGoTrueClient(
                url=self.auth_url,
                headers=self.headers,
                storage=storage,
                storage_key="careertrack",
                persist_session=False,
                auto_refresh_token=False,
                flow_type="pkce",
                http_client=http,
            )

    def start(self):
        storage = SyncMemoryStorage()
        with self.client(storage) as client:
            result = client.sign_in_with_oauth(
                {"provider": "github", "options": {"redirect_to": self.callback_url}}
            )
        verifier = storage.get_item("careertrack-code-verifier")
        if not verifier or len(verifier) < 43:
            raise IdentityDenied()
        return result.url, verifier

    def exchange(self, code, verifier):
        try:
            with self.client() as client:
                result = client.exchange_code_for_session(
                    {"auth_code": code, "code_verifier": verifier}
                )
            return self._tokens(result)
        except Exception:
            raise IdentityDenied() from None

    def refresh(self, refresh_token):
        try:
            with self.client() as client:
                return self._tokens(client.refresh_session(refresh_token))
        except Exception:
            raise IdentityDenied() from None

    @staticmethod
    def _tokens(result):
        if (
            not result.session
            or not result.session.access_token
            or not result.session.refresh_token
        ):
            raise IdentityDenied()
        # Discard user/email/GitHub provider tokens immediately; only Auth token pair retained.
        return {"access": result.session.access_token, "refresh": result.session.refresh_token}

    def logout(self, access_token):
        # Same public Auth logout endpoint used by SDK; authenticated by end-user JWT.
        # No admin API, admin key or shared in-memory SDK session.
        try:
            with httpx.Client(timeout=8, follow_redirects=False, trust_env=False) as client:
                response = client.post(
                    self.auth_url + "/logout",
                    params={"scope": "local"},
                    headers=self.headers | {"Authorization": "Bearer " + access_token},
                )
                return response.status_code in {200, 204, 401, 403, 404}
        except httpx.HTTPError:
            return False
