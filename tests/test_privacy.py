"""Privacy tests are exclusively synthetic. No external account deletion is performed."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet
from sqlalchemy.exc import DBAPIError
from test_rls import ISSUER, VerifiedFixture, owner
from test_rls import accounts as accounts

from careertrack.auth_sessions import AuthSessions, SecurityStore, digest, random_secret
from careertrack.authorization import ResourceUnavailable
from careertrack.identity import IdentityDenied, IdentityService, VerifiedIdentity
from careertrack.models import (
    Application,
    ApplicationEvent,
    AppUser,
    DeletionRequest,
    IdentityBinding,
    UserPreference,
)
from careertrack.privacy import PrivacyDenied, PrivacyService, confirm_external_deletion
from careertrack.security_models import ServerSession


@pytest.fixture
def privacy(accounts, postgres):
    store = SecurityStore(
        postgres.security_url, [Fernet.generate_key().decode()], "test-rate-secret-" * 3
    )
    identities = {}
    verifier = type("VerifiedDouble", (), {"verify": lambda self, token: identities[token]})()
    auth = AuthSessions(store, accounts.db, object(), verifier, ISSUER)
    handles = {}
    now = datetime.now(UTC)
    with store.database.transaction() as s:
        for name, context in (("a1", accounts.a), ("a2", accounts.a), ("b", accounts.b)):
            sid = random_secret()
            handles[name] = sid
            access = "synthetic-access-" + name
            identities[access] = VerifiedIdentity(
                ISSUER, context.user_id, context.provider_session_id, context.verified_until
            )
            s.add(
                ServerSession(
                    sid_hash=digest(sid),
                    owner_id=context.user_id,
                    sealed=store.seal(
                        {
                            "access": access,
                            "refresh": "synthetic-refresh-" + name,
                            "session_id": str(context.provider_session_id),
                            "csrf": random_secret(),
                            "expires": context.verified_until.timestamp(),
                            "authenticated_at": now.timestamp(),
                        }
                    ),
                    created_at=now,
                    last_seen_at=now,
                    absolute_expires_at=now + timedelta(hours=8),
                )
            )
    try:
        yield PrivacyService(accounts.authorization, auth), auth, handles
    finally:
        store.database.dispose()


def test_p01_portability_minimum_owned_data(accounts, privacy):
    service, _, _ = privacy
    result = service.export_own(accounts.a)
    assert len(result["applications"]) == len(result["events"]) == 1
    assert result["applications"][0]["id"] == str(accounts.apps[0])
    assert result["applications"][0]["salary_min"] == "123.45"
    text = json.dumps(result)
    assert str(accounts.b.user_id) not in text and str(accounts.apps[1]) not in text
    for key in (
        "access",
        "refresh",
        "session_id",
        "owner_id",
        "issuer",
        "subject",
        "legacy_source_fingerprint",
    ):
        assert key not in result["applications"][0] and key not in result["profile"]
    assert "synthetic-refresh" not in text and "synthetic-access" not in text


def test_p02_archive_delete_own_and_foreign_denial(accounts, privacy, postgres):
    service, _, _ = privacy
    service.archive(accounts.a, accounts.apps[0])
    with pytest.raises(ResourceUnavailable):
        service.archive(accounts.a, accounts.apps[1])
    with pytest.raises(ResourceUnavailable):
        service.delete_application(accounts.a, accounts.apps[1])
    with postgres.restore.connect() as c:
        assert (
            c.scalar(sa.select(Application.archived_at).where(Application.id == accounts.apps[0]))
            is not None
        )
        assert (
            c.scalar(sa.select(Application.archived_at).where(Application.id == accounts.apps[1]))
            is None
        )
    service.delete_application(accounts.a, accounts.apps[0])
    with postgres.restore.connect() as c:
        assert (
            c.scalar(
                sa.select(sa.func.count())
                .select_from(ApplicationEvent)
                .where(ApplicationEvent.owner_id == accounts.a.user_id)
            )
            == 0
        )
        assert c.scalar(sa.select(sa.func.count()).select_from(Application)) == 1


def test_p03_delete_request_atomic_business_data_and_owner_sessions(accounts, privacy, postgres):
    service, auth, handles = privacy
    verified, _ = auth.resolve(handles["a1"])
    result = service.request_account_deletion(verified)
    assert result == {
        "status": "deletion_pending",
        "local_business_data_deleted": True,
        "external_identity_deleted": False,
        "sessions_revoked": True,
    }
    for name in ("a1", "a2"):
        with pytest.raises(IdentityDenied):
            auth.resolve(handles[name])
    assert auth.resolve(handles["b"])[0].user_id == accounts.b.user_id
    with postgres.restore.connect() as c:
        assert (
            c.scalar(sa.select(AppUser.state).where(AppUser.id == accounts.a.user_id))
            == "deletion_pending"
        )
        for model in (Application, ApplicationEvent, UserPreference):
            assert (
                c.scalar(
                    sa.select(sa.func.count())
                    .select_from(model)
                    .where(model.owner_id == accounts.a.user_id)
                )
                == 0
            )
        assert (
            c.scalar(
                sa.select(DeletionRequest.state).where(
                    DeletionRequest.owner_id == accounts.a.user_id
                )
            )
            == "pending"
        )
    with auth.store.database.transaction() as s:
        for name in ("a1", "a2"):
            assert auth.store.open(s.get(ServerSession, digest(handles[name])).sealed) == {}


@pytest.mark.parametrize(
    "stale", [None, datetime(2099, 1, 1), datetime.now(UTC) - timedelta(minutes=6)]
)
def test_p04_requires_recent_oauth_return_not_refresh(accounts, privacy, postgres, stale):
    service, _, _ = privacy
    with pytest.raises(PrivacyDenied):
        service.request_account_deletion(replace(accounts.a, authenticated_at=stale))
    with postgres.restore.connect() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(Application)) == 2
        assert c.scalar(sa.select(sa.func.count()).select_from(DeletionRequest)) == 0


def test_p05_external_deletion_distinct_offline_and_tombstone(accounts, privacy, postgres):
    service, auth, handles = privacy
    service.request_account_deletion(auth.resolve(handles["a1"])[0])
    with pytest.raises(PrivacyDenied):
        confirm_external_deletion(
            postgres.privacy, owner_id=accounts.a.user_id, confirmed=False, receipt_digest="a" * 64
        )
    result = confirm_external_deletion(
        postgres.privacy, owner_id=accounts.a.user_id, confirmed=True, receipt_digest="a" * 64
    )
    assert result["local_profile_removed"]
    assert (
        confirm_external_deletion(
            postgres.privacy, owner_id=accounts.a.user_id, confirmed=True, receipt_digest="a" * 64
        )["status"]
        == "external_confirmation_previously_recorded"
    )
    with postgres.restore.connect() as c:
        assert (
            c.scalar(
                sa.select(sa.func.count())
                .select_from(AppUser)
                .where(AppUser.id == accounts.a.user_id)
            )
            == 0
        )
        assert (
            c.scalar(
                sa.select(sa.func.count())
                .select_from(IdentityBinding)
                .where(IdentityBinding.user_id == accounts.a.user_id)
            )
            == 0
        )
        assert (
            c.scalar(
                sa.select(DeletionRequest.state).where(
                    DeletionRequest.owner_id == accounts.a.user_id
                )
            )
            == "external_confirmed"
        )
    with pytest.raises(IdentityDenied):
        IdentityService(
            accounts.db, VerifiedFixture(accounts.a.user_id), expected_issuer=ISSUER
        ).authenticate("synthetic-proof")


def test_p06_runtime_cannot_forge_external_confirmation(accounts, privacy, postgres):
    service, auth, handles = privacy
    service.request_account_deletion(auth.resolve(handles["a1"])[0])
    for sql in (
        "UPDATE careertrack.deletion_requests SET state='external_confirmed'",
        "DELETE FROM careertrack.deletion_requests",
    ):
        with pytest.raises(DBAPIError):
            with postgres.raw_runtime.begin() as c:
                owner(c, accounts.a.user_id)
                c.execute(sa.text(sql))
    with pytest.raises(PrivacyDenied):
        confirm_external_deletion(
            postgres.raw_runtime,
            owner_id=accounts.a.user_id,
            confirmed=True,
            receipt_digest="a" * 64,
        )


def test_p07_partial_session_failure_still_fails_closed(accounts, privacy, postgres, monkeypatch):
    service, auth, handles = privacy
    context, _ = auth.resolve(handles["a1"])

    def unavailable(context):
        raise sa.exc.OperationalError("synthetic", None, Exception("unavailable"))

    monkeypatch.setattr(auth, "revoke_owner", unavailable)
    result = service.request_account_deletion(context)
    assert result["status"] == "deletion_pending" and not result["sessions_revoked"]
    # Committed domain state/ledger denies even if bulk session revocation needs retry.
    with pytest.raises(IdentityDenied):
        auth.resolve(handles["a1"])
    with postgres.restore.connect() as c:
        assert (
            c.scalar(sa.select(AppUser.state).where(AppUser.id == accounts.a.user_id))
            == "deletion_pending"
        )
