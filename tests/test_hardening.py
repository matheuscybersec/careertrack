"""Complementary hardening. Provider outages/rotation are controlled simulations."""

from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest
from test_authentication import CLIENT_BASE, ORIGIN, login, sid
from test_authentication import crypto as crypto
from test_authentication import web as web

from careertrack import create_app
from careertrack.auth_sessions import AuthSessions, SecurityStore, digest
from careertrack.database import Database
from careertrack.identity import IdentityDenied
from careertrack.models import AppUser
from careertrack.security_models import ServerSession


def test_h01_https_only_hsts_and_cookies_production_boundary():
    app = create_app(
        "production",
        {
            "DATABASE_URL": "postgresql+psycopg://ct_runtime@localhost/careertrack_synthetic?sslmode=verify-full&sslrootcert=/tmp/synthetic-ca.pem",
            "SECRET_KEY": "synthetic-production-test-secret-" * 2,
        },
    )
    try:
        client = app.test_client()
        assert (
            "Strict-Transport-Security"
            not in client.get("/health/live", base_url="http://example.invalid").headers
        )
        response = client.get("/health/live", base_url="https://example.invalid")
        assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        assert app.config["SESSION_COOKIE_SECURE"] and app.config["SESSION_COOKIE_HTTPONLY"]
    finally:
        app.extensions["careertrack_db"].dispose()


def test_h02_request_limit_and_output_minimization(web):
    app, auth, _ = web
    client = app.test_client()
    response = client.post(
        "/auth/login", base_url=CLIENT_BASE, data={"csrf": "x" * 70000}, headers={"Origin": ORIGIN}
    )
    assert response.status_code == 413 and len(response.data) < 1024
    login(client)
    context, _ = auth.resolve(sid(client))
    with auth.authorization.transaction(context) as scope:
        scope.edit(AppUser, context.user_id, {"display_name": "<script>alert('x')</script>"})
    response = client.get("/", base_url=CLIENT_BASE)
    assert "<script>" not in response.text
    assert "Strict-Transport-Security" not in response.headers
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_h03_independent_workers_refresh_and_residual_jwt_revocation(web):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    cookie = sid(client)
    store = SecurityStore(
        app.config["SESSION_DATABASE_URL"],
        app.config["SESSION_ENCRYPTION_KEYS"],
        app.config["SECRET_KEY"],
    )
    domain = Database(app.config["DATABASE_URL"])
    worker = AuthSessions(store, domain, provider, auth.verifier, app.config["AUTH_ISSUER"])
    try:
        with auth.store.database.transaction() as s:
            row = s.get(ServerSession, digest(cookie))
            data = auth.store.open(row.sealed)
            authenticated = data["authenticated_at"]
            data["expires"] = 0
            row.sealed = auth.store.seal(data)
        with ThreadPoolExecutor(max_workers=2) as threads:
            results = list(threads.map(lambda service: service.resolve(cookie), (auth, worker)))
        assert provider.refresh_calls == 1 and results[0][0].user_id == results[1][0].user_id
        with auth.store.database.transaction() as s:
            data = auth.store.open(s.get(ServerSession, digest(cookie)).sealed)
            assert data["authenticated_at"] == authenticated
            still_valid_token = data["access"]
        assert auth.logout(cookie, results[0][1])
        # External JWT signature can remain valid; local application must reject the SID.
        assert auth.verifier.verify(still_valid_token).subject == results[0][0].user_id
        with pytest.raises(IdentityDenied):
            worker.resolve(cookie)
    finally:
        store.database.dispose()
        domain.dispose()


def test_h04_jwks_outage_fails_closed_then_recovers(web, crypto, monkeypatch):
    app, auth, _ = web
    client = app.test_client()
    login(client)
    cookie = sid(client)
    fetch = crypto.verifier.jwks.fetch_data
    crypto.verifier.jwks.jwk_set_cache.put(None)

    def offline():
        raise jwt.PyJWKClientConnectionError("synthetic outage")

    monkeypatch.setattr(crypto.verifier.jwks, "fetch_data", offline)
    assert client.get("/auth/status", base_url=CLIENT_BASE).status_code == 503
    with auth.store.database.transaction() as s:
        assert s.get(ServerSession, digest(cookie)).revoked_at is None
    monkeypatch.setattr(crypto.verifier.jwks, "fetch_data", fetch)
    assert client.get("/auth/status", base_url=CLIENT_BASE).status_code == 200


def test_h05_logout_rejects_owner_parameters_without_revoking(web):
    app, auth, _ = web
    client = app.test_client()
    login(client)
    cookie = sid(client)
    _, csrf = auth.resolve(cookie)
    response = client.post(
        "/auth/logout",
        base_url=CLIENT_BASE,
        data={"csrf": csrf, "owner_id": "browser-owner"},
        headers={"Origin": ORIGIN},
    )
    assert response.status_code == 403
    assert auth.resolve(cookie)[0].user_id


def test_h06_offline_data_roles_cannot_be_web_runtime(postgres):
    for url in (postgres.restore_url, postgres.backup_url, postgres.importer_url):
        database = Database(url)
        try:
            with pytest.raises(RuntimeError, match="runtime"):
                database.check_runtime_role()
        finally:
            database.dispose()
