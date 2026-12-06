"""PostgreSQL isolation assertions use raw_runtime: no synthetic owner event hook."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from threading import Barrier
from types import SimpleNamespace
from uuid import uuid4

import pytest
import sqlalchemy as sa
from conftest import migrate
from legacy_fixtures import row as legacy_row
from legacy_fixtures import write_source
from sqlalchemy.exc import DBAPIError, IntegrityError

from careertrack.authorization import Authorization
from careertrack.database import Database
from careertrack.identity import IdentityService, VerifiedIdentity
from careertrack.legacy_import.service import run_import
from careertrack.models import (
    Application,
    ApplicationEvent,
    AppUser,
    DeletionRequest,
    IdentityBinding,
    UserPreference,
)

ISSUER = "https://synthetic-rls.example.invalid/auth/v1"


class VerifiedFixture:
    def __init__(self, subject):
        self.value = VerifiedIdentity(
            ISSUER, subject, uuid4(), datetime.now(UTC) + timedelta(minutes=15)
        )

    def verify(self, assertion):
        return self.value


def owner(connection, subject):
    connection.execute(
        sa.text("SELECT set_config('app.user_id', :owner, true)"),
        {"owner": str(subject) if subject is not None else ""},
    )


@pytest.fixture
def accounts(postgres, session):
    database = Database(postgres.runtime_url)
    authorization = Authorization(database, ISSUER)
    contexts = []
    apps = []
    events = []
    for index in range(2):
        verifier = VerifiedFixture(uuid4())
        context = IdentityService(database, verifier, expected_issuer=ISSUER).authenticate(
            "synthetic-proof"
        )
        context = replace(context, authenticated_at=datetime.now(UTC))
        contexts.append(context)
        with authorization.transaction(context) as scope:
            application = Application(
                owner_id=context.user_id,
                company="Empresa Sintética " + str(index),
                role="Teste",
                application_date=date(2026, 1, 1),
                notes="Sintético: 'ação'; 10%\nlinha",
                salary_min=Decimal("123.45"),
                salary_max=Decimal("456.78"),
                currency="BRL",
                salary_period="mês",
            )
            scope._session.add(application)
            scope._session.flush()
            event = ApplicationEvent(
                application_id=application.id, owner_id=context.user_id, event_type="response"
            )
            scope._session.add(event)
            scope._session.flush()
            apps.append(application.id)
            events.append(event.id)
    try:
        yield SimpleNamespace(
            a=contexts[0],
            b=contexts[1],
            apps=apps,
            events=events,
            db=database,
            authorization=authorization,
        )
    finally:
        with postgres.security.begin() as c:
            c.execute(sa.text("DELETE FROM careertrack_security.server_sessions"))
            c.execute(sa.text("DELETE FROM careertrack_security.login_transactions"))
        database.dispose()


def test_d01_enabled_force_roles_and_no_context(accounts, postgres):
    with postgres.raw_runtime.connect() as c:
        flags = c.execute(
            sa.text(
                "SELECT current_user,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb "
                "FROM pg_roles WHERE rolname=current_user"
            )
        ).one()
        assert flags[0] == "ct_runtime" and not any(flags[1:])
        assert (
            c.scalar(
                sa.text(
                    "SELECT count(*) FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace "
                    "WHERE n.nspname='careertrack' AND t.relkind='r' "
                    "AND t.relrowsecurity AND t.relforcerowsecurity"
                )
            )
            == 6
        )
        for table in (
            "app_users",
            "applications",
            "application_events",
            "user_preferences",
            "identity_bindings",
            "deletion_requests",
        ):
            assert c.scalar(sa.text(f"SELECT count(*) FROM careertrack.{table}")) == 0


@pytest.mark.parametrize(
    "malformed",
    [
        None,
        "",
        "invalid",
        "00000000-0000-0000-0000-000000000000",
        "x'; DROP TABLE careertrack.app_users;--",
    ],
)
def test_d02_malformed_or_absent_identity_denies(accounts, postgres, malformed):
    with postgres.raw_runtime.begin() as c:
        owner(c, malformed)
        assert c.scalar(sa.text("SELECT count(*) FROM careertrack.applications")) == 0


def test_d03_own_rows_aggregate_and_cross_read(accounts, postgres):
    for context, own_index in ((accounts.a, 0), (accounts.b, 1)):
        with postgres.raw_runtime.begin() as c:
            owner(c, context.user_id)
            assert c.execute(
                sa.text("SELECT id FROM careertrack.applications")
            ).scalars().all() == [accounts.apps[own_index]]
            assert c.scalar(
                sa.text("SELECT sum(salary_min) FROM careertrack.applications")
            ) == Decimal("123.45")
            assert c.execute(
                sa.text("SELECT id FROM careertrack.application_events")
            ).scalars().all() == [accounts.events[own_index]]
            assert c.scalar(sa.text("SELECT count(*) FROM careertrack.user_preferences")) == 1
            assert c.scalar(sa.text("SELECT count(*) FROM careertrack.identity_bindings")) == 1
            assert c.scalar(sa.text("SELECT count(*) FROM careertrack.app_users")) == 1


@pytest.mark.parametrize("action", ["insert", "transfer", "preference", "event", "no-context"])
def test_d04_write_checks_and_immutable_owner(accounts, postgres, action):
    with pytest.raises(DBAPIError):
        with postgres.raw_runtime.begin() as c:
            if action != "no-context":
                owner(c, accounts.a.user_id)
            if action in {"insert", "no-context"}:
                c.execute(
                    sa.insert(Application).values(
                        id=uuid4(),
                        owner_id=accounts.b.user_id,
                        company="Invalid scope",
                        role="Demo",
                        application_date=date(2026, 1, 1),
                    )
                )
            elif action == "transfer":
                c.execute(
                    sa.update(Application)
                    .where(Application.id == accounts.apps[0])
                    .values(owner_id=accounts.b.user_id)
                )
            elif action == "preference":
                c.execute(sa.insert(UserPreference).values(owner_id=accounts.b.user_id))
            else:
                c.execute(
                    sa.insert(ApplicationEvent).values(
                        id=uuid4(),
                        application_id=accounts.apps[0],
                        owner_id=accounts.b.user_id,
                        event_type="response",
                    )
                )
    with postgres.raw_runtime.begin() as c:
        owner(c, accounts.a.user_id)
        assert (
            c.scalar(sa.select(Application.owner_id).where(Application.id == accounts.apps[0]))
            == accounts.a.user_id
        )


def test_d05_cross_update_delete_and_composite_fk(accounts, postgres):
    with postgres.raw_runtime.begin() as c:
        owner(c, accounts.a.user_id)
        assert (
            c.execute(
                sa.update(Application)
                .where(Application.id == accounts.apps[1])
                .values(company="attack")
            ).rowcount
            == 0
        )
        assert (
            c.execute(sa.delete(Application).where(Application.id == accounts.apps[1])).rowcount
            == 0
        )
        assert (
            c.execute(
                sa.update(UserPreference)
                .where(UserPreference.owner_id == accounts.b.user_id)
                .values(campaign_goal=1)
            ).rowcount
            == 0
        )
        assert (
            c.execute(
                sa.delete(ApplicationEvent).where(ApplicationEvent.id == accounts.events[1])
            ).rowcount
            == 0
        )
    with pytest.raises(IntegrityError) as fk:
        with postgres.raw_runtime.begin() as c:
            owner(c, accounts.a.user_id)
            c.execute(
                sa.insert(ApplicationEvent).values(
                    id=uuid4(),
                    application_id=accounts.apps[1],
                    owner_id=accounts.a.user_id,
                    event_type="response",
                )
            )
    assert fk.value.orig.sqlstate == "23503"


def test_d06_pool_A_B_A_and_commit_rollback(accounts, postgres):
    for context in (accounts.a, accounts.b, accounts.a):
        with postgres.raw_runtime.begin() as c:
            owner(c, context.user_id)
            assert c.execute(sa.select(Application.owner_id)).scalars().all() == [context.user_id]
        with postgres.raw_runtime.connect() as c:
            assert c.scalar(sa.text("SELECT current_setting('app.user_id',true)")) in (None, "")
    with pytest.raises(RuntimeError):
        with postgres.raw_runtime.begin() as c:
            owner(c, accounts.b.user_id)
            c.execute(sa.update(Application).values(notes="rollback"))
            raise RuntimeError("synthetic failure")
    with postgres.raw_runtime.begin() as c:
        assert c.scalar(sa.text("SELECT current_setting('app.user_id',true)")) in (None, "")
        owner(c, accounts.b.user_id)
        assert c.scalar(sa.select(Application.notes)) == "Sintético: 'ação'; 10%\nlinha"


def test_d07_concurrent_contexts(accounts, postgres):
    barrier = Barrier(2)

    def query(context):
        with postgres.raw_runtime.begin() as c:
            owner(c, context.user_id)
            barrier.wait(timeout=5)
            return c.execute(sa.select(Application.owner_id)).scalars().all()

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert list(workers.map(query, [accounts.a, accounts.b])) == [
            [accounts.a.user_id],
            [accounts.b.user_id],
        ]
    with postgres.raw_runtime.connect() as a, postgres.raw_runtime.connect() as b:
        assert all(
            c.scalar(sa.text("SELECT current_setting('app.user_id',true)")) in (None, "")
            for c in (a, b)
        )


@pytest.mark.parametrize(
    "sql",
    [
        "SET ROLE ct_migrator",
        "SET ROLE ct_backup",
        "SET ROLE ct_session",
        "SET ROLE ct_restore",
        "ALTER TABLE careertrack.applications DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE careertrack.applications NO FORCE ROW LEVEL SECURITY",
        "TRUNCATE careertrack.applications CASCADE",
        "ALTER ROLE ct_runtime BYPASSRLS",
    ],
)
def test_d08_runtime_cannot_elevate_or_disable(accounts, postgres, sql):
    with pytest.raises(DBAPIError):
        with postgres.raw_runtime.begin() as c:
            owner(c, accounts.a.user_id)
            c.execute(sa.text(sql))


def test_d09_row_security_off_does_not_bypass(accounts, postgres):
    with pytest.raises(DBAPIError):
        with postgres.raw_runtime.begin() as c:
            owner(c, accounts.a.user_id)
            c.execute(sa.text("SET LOCAL row_security=off"))
            c.execute(sa.select(Application))


def test_d10_sql_credential_can_spoof_guc_documented_trust_limit(accounts, postgres):
    # Intentionally demonstrates the residual trust boundary; no claim of invulnerability.
    with postgres.raw_runtime.begin() as c:
        owner(c, accounts.b.user_id)
        assert c.execute(sa.select(Application.id)).scalars().all() == [accounts.apps[1]]


def test_d11_concurrent_first_provision_under_force_rls(accounts, postgres):
    subject = uuid4()
    service = IdentityService(accounts.db, VerifiedFixture(subject), expected_issuer=ISSUER)
    with ThreadPoolExecutor(max_workers=2) as workers:
        result = list(workers.map(lambda _: service.authenticate("synthetic-proof"), range(2)))
    assert {c.user_id for c in result} == {subject}
    with postgres.raw_runtime.begin() as c:
        owner(c, subject)
        for model in (AppUser, UserPreference, IdentityBinding):
            assert c.scalar(sa.select(sa.func.count()).select_from(model)) == 1


def test_d12_import_and_segregated_roles(accounts, postgres, tmp_path):
    path = tmp_path / "synthetic.sqlite"
    write_source(path, [legacy_row()])
    report = run_import(
        postgres.importer, source=path, owner_id=accounts.a.user_id, source_id=uuid4(), commit=True
    )
    assert report["status"] == "committed" and report["imported"] == 1
    for engine, sql in [
        (postgres.raw_runtime, "SELECT * FROM careertrack_security.server_sessions"),
        (postgres.security, "SELECT * FROM careertrack.applications"),
        (postgres.backup, "DELETE FROM careertrack.applications"),
        (postgres.privacy, "SELECT * FROM careertrack.applications"),
        (postgres.importer, "DELETE FROM careertrack.applications"),
    ]:
        with pytest.raises(DBAPIError):
            with engine.begin() as c:
                c.execute(sa.text(sql))
    assert (
        run_import(
            postgres.raw_runtime,
            source=path,
            owner_id=accounts.a.user_id,
            source_id=uuid4(),
            commit=True,
        )["status"]
        == "rejected"
    )


def test_d13_blocked_profile_hides_business_rows(accounts, postgres):
    with accounts.authorization.transaction(accounts.a) as scope:
        scope.get(AppUser, accounts.a.user_id).state = "blocked"
    with postgres.raw_runtime.begin() as c:
        owner(c, accounts.a.user_id)
        assert c.scalar(sa.select(sa.func.count()).select_from(Application)) == 0
        assert c.scalar(sa.select(sa.func.count()).select_from(UserPreference)) == 0


def test_d14_ledger_downgrade_refuses_loss(accounts, postgres):
    with accounts.authorization.transaction(accounts.a) as scope:
        scope._session.execute(
            sa.insert(DeletionRequest.__table__).values(owner_id=accounts.a.user_id)
        )
    with pytest.raises(RuntimeError, match="ledger"):
        migrate(postgres.migration_url, "0005_owner_rls", downgrade=True)
    with postgres.migrator.connect() as c:
        assert c.scalar(sa.text("SELECT version_num FROM alembic_version")) == "0006_privacy_ledger"


def test_d15_database_timeout_rolls_back_and_clears_context(accounts):
    with pytest.raises(DBAPIError) as failure:
        with accounts.authorization.transaction(accounts.a) as scope:
            assert scope._session.scalar(sa.text("SHOW statement_timeout")) == "10s"
            scope._session.execute(sa.text("SET LOCAL statement_timeout='50ms'"))
            scope._session.execute(sa.text("SELECT pg_sleep(0.2)"))
    assert failure.value.orig.sqlstate == "57014"
    with accounts.db.engine.connect() as c:
        assert c.scalar(sa.text("SELECT current_setting('app.user_id',true)")) in (None, "")
        assert c.scalar(sa.text("SHOW statement_timeout")) == "0"
