"""C1 uses a trusted verifier DOUBLE. These are not JWT/OAuth/Supabase tests."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from conftest import migrate, set_owner
from sqlalchemy.exc import DBAPIError, IntegrityError

from careertrack import create_app
from careertrack.database import Database
from careertrack.identity import IdentityDenied, IdentityService, VerifiedIdentity
from careertrack.models import AppUser, IdentityBinding, UserPreference

ISSUER = "https://synthetic.example.invalid/auth/v1"


class TrustedVerifierDouble:
    def __init__(self, identity):
        self.identity = identity
        self.calls = 0

    def verify(self, assertion):
        self.calls += 1
        if assertion != "synthetic-assertion":
            raise IdentityDenied()
        return self.identity


@pytest.fixture
def identity():
    return VerifiedIdentity(ISSUER, uuid4(), uuid4(), datetime.now(UTC) + timedelta(minutes=10))


@pytest.fixture
def service(postgres, session, identity):
    set_owner(session, identity.subject)
    # session fixture cleans synthetic profiles; service owns its transaction.
    database = Database(postgres.runtime_url)
    verifier = TrustedVerifierDouble(identity)
    try:
        yield IdentityService(database, verifier, expected_issuer=ISSUER)
    finally:
        database.dispose()


def counts(session):
    # Global cardinality is an offline audit, not a user-visible RLS assertion.
    with session.info["cardinality_audit_engine"].connect() as audit:
        return tuple(
            audit.scalar(sa.select(sa.func.count()).select_from(table))
            for table in (AppUser, IdentityBinding, UserPreference)
        )


def test_c01_valid_identity_and_defaults(service, session, identity):
    context = service.authenticate("synthetic-assertion")
    assert context.user_id == context.subject == identity.subject
    assert context.issuer == ISSUER
    assert context.provider_session_id == identity.provider_session_id
    assert context.verified_until == identity.expires_at
    assert counts(session) == (1, 1, 1)
    user = session.get(AppUser, context.user_id)
    pref = session.get(UserPreference, context.user_id)
    binding = session.get(IdentityBinding, context.user_id)
    assert user.display_name is None and user.state == "active"
    assert (pref.campaign_goal, pref.timezone, pref.locale) == (80, "America/Sao_Paulo", "pt-BR")
    assert binding.issuer == ISSUER and binding.subject == identity.subject
    assert str(identity.subject) not in repr(context)
    assert ISSUER not in repr(identity)


def test_c02_idempotent_no_preference_or_profile_overwrite(service, session, identity):
    service.authenticate("synthetic-assertion")
    session.get(UserPreference, identity.subject).campaign_goal = 123
    session.get(AppUser, identity.subject).display_name = "Pessoa sintética"
    session.commit()
    service.authenticate("synthetic-assertion")
    session.expire_all()
    assert counts(session) == (1, 1, 1)
    assert session.get(UserPreference, identity.subject).campaign_goal == 123
    assert session.get(AppUser, identity.subject).display_name == "Pessoa sintética"


@pytest.mark.parametrize("assertion", [None, "", 42, {}, "x" * 16385, "invalid"])
def test_c03_absent_or_invalid_assertion(service, session, assertion):
    with pytest.raises(IdentityDenied, match="^Autenticação não autorizada.$"):
        service.authenticate(assertion)
    assert counts(session) == (0, 0, 0)


@pytest.mark.parametrize(
    "changes",
    [
        {"issuer": "https://other.example.invalid/auth/v1"},
        {"subject": "browser-owner"},
        {"subject": None},
        {"subject": UUID(int=0)},
        {"provider_session_id": None},
        {"provider_session_id": UUID(int=0)},
        {"expires_at": datetime(2000, 1, 1, tzinfo=UTC)},
        {"expires_at": datetime(2099, 1, 1)},
        {"expires_at": None},
    ],
)
def test_c04_invalid_verifier_output(service, session, identity, changes):
    service.verifier.identity = replace(identity, **changes)
    with pytest.raises(IdentityDenied):
        service.authenticate("synthetic-assertion")
    assert counts(session) == (0, 0, 0)


@pytest.mark.parametrize("output", [None, {}, SimpleNamespace(subject=uuid4())])
def test_c05_no_untyped_claim_dictionary(service, session, output):
    service.verifier.identity = output
    with pytest.raises(IdentityDenied):
        service.authenticate("synthetic-assertion")
    assert counts(session) == (0, 0, 0)


@pytest.mark.parametrize("state", ["blocked", "deletion_pending"])
def test_c06_inactive_profile_not_reactivated(service, session, identity, state):
    service.authenticate("synthetic-assertion")
    session.get(AppUser, identity.subject).state = state
    session.commit()
    with pytest.raises(IdentityDenied):
        service.authenticate("synthetic-assertion")
    session.expire_all()
    assert session.get(AppUser, identity.subject).state == state
    assert counts(session) == (1, 1, 1)


def test_c07_unbound_profile_not_adopted(service, session, identity):
    session.add(AppUser(id=identity.subject))
    session.commit()
    with pytest.raises(IdentityDenied):
        service.authenticate("synthetic-assertion")
    assert counts(session) == (1, 0, 0)


def test_c08_different_issuer_cannot_rebind(service, session, identity):
    service.authenticate("synthetic-assertion")
    other = "https://other.example.invalid/auth/v1"
    service.verifier.identity = replace(identity, issuer=other)
    other_service = IdentityService(service.database, service.verifier, expected_issuer=other)
    with pytest.raises(IdentityDenied):
        other_service.authenticate("synthetic-assertion")
    assert session.get(IdentityBinding, identity.subject).issuer == ISSUER


def test_c09_database_rejects_third_party_link(service, session, identity):
    service.authenticate("synthetic-assertion")
    session.get(IdentityBinding, identity.subject).subject = uuid4()
    with pytest.raises(DBAPIError):
        session.commit()
    session.rollback()
    assert session.get(IdentityBinding, identity.subject).subject == identity.subject


def test_c10_preference_failure_rolls_back_entire_provision(service, session):
    def inject_invalid_goal(mapper, connection, target):
        target.campaign_goal = 0

    sa.event.listen(UserPreference, "before_insert", inject_invalid_goal)
    try:
        with pytest.raises(IntegrityError):
            service.authenticate("synthetic-assertion")
    finally:
        sa.event.remove(UserPreference, "before_insert", inject_invalid_goal)
    assert counts(session) == (0, 0, 0)


def test_c11_concurrent_first_logins(service, session, identity):
    with ThreadPoolExecutor(max_workers=2) as executor:
        contexts = list(
            executor.map(lambda _: service.authenticate("synthetic-assertion"), range(2))
        )
    assert {context.user_id for context in contexts} == {identity.subject}
    assert counts(session) == (1, 1, 1)


def test_c12_two_independent_identities(service, session, identity):
    a = service.authenticate("synthetic-assertion")
    service.verifier.identity = replace(identity, subject=uuid4(), provider_session_id=uuid4())
    b = service.authenticate("synthetic-assertion")
    assert a.user_id != b.user_id
    assert counts(session) == (2, 2, 2)
    assert session.get(IdentityBinding, a.user_id).subject == a.subject
    set_owner(session, b.user_id)
    assert session.get(IdentityBinding, b.user_id).subject == b.subject


def test_c13_owner_argument_not_accepted(service, session):
    with pytest.raises(TypeError):
        service.authenticate("synthetic-assertion", owner_id=uuid4())
    assert counts(session) == (0, 0, 0)


@pytest.mark.parametrize(
    "issuer",
    [
        "http://example.invalid/auth/v1",
        "https://example.invalid/",
        "https://example.invalid/auth/v1?attacker=1",
        "https://name@example.invalid/auth/v1",
    ],
)
def test_c14_fixed_issuer_configuration(service, issuer):
    with pytest.raises(ValueError):
        IdentityService(service.database, service.verifier, expected_issuer=issuer)


def test_c15_no_http_authentication_backdoor(postgres):
    app = create_app("testing", {"DATABASE_URL": postgres.runtime_url})
    try:
        client = app.test_client()
        for route in ("/auth/login", "/auth/callback", "/auth/status", "/auth/logout"):
            assert client.get(route, query_string={"owner_id": str(uuid4())}).status_code == 404
    finally:
        app.extensions["careertrack_db"].dispose()


@pytest.mark.parametrize("has_binding", [False, True])
def test_c16_downgrade_refuses_identity_loss(service, session, identity, postgres, has_binding):
    if has_binding:
        service.authenticate("synthetic-assertion")
    else:
        session.add(AppUser(id=identity.subject, state="blocked"))
        session.commit()
    with pytest.raises(RuntimeError, match="Downgrade exige revisão"):
        migrate(postgres.migration_url, "0002_legacy_integrity", downgrade=True)
    with postgres.migrator.connect() as c:
        assert c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0006_privacy_ledger"
        )
    session.expire_all()
    assert session.get(AppUser, identity.subject) is not None
