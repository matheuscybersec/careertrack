import io
import json
import logging
from datetime import UTC, date, datetime
from uuid import uuid4

import pytest
import sqlalchemy as sa
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from conftest import migrate, set_owner
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from careertrack import create_app
from careertrack.config import ConfigurationError
from careertrack.database import Database
from careertrack.logging_config import SafeFormatter
from careertrack.models import Application, ApplicationEvent, AppUser, Base, UserPreference
from careertrack.security_models import SecurityBase


def user(session):
    owner = uuid4()
    set_owner(session, owner)
    session.add(AppUser(id=owner))
    session.commit()
    return owner


def application(owner, **changes):
    return Application(
        **(
            {
                "owner_id": owner,
                "company": "Empresa Demo Ágil",
                "role": "Analista Demo",
                "application_date": date(2026, 1, 1),
            }
            | changes
        )
    )


def test_f01_schema_and_model_alignment(postgres):
    with postgres.migrator.connect() as c:
        inspector = sa.inspect(c)
        assert set(inspector.get_table_names(schema="careertrack")) == {
            "app_users",
            "applications",
            "application_events",
            "user_preferences",
            "identity_bindings",
            "deletion_requests",
        }
        ctx = MigrationContext.configure(
            c,
            opts={
                "include_schemas": True,
                "include_object": lambda obj, name, kind, reflected, compare: (
                    not (kind == "table" and name == "alembic_version")
                ),
            },
        )
        assert compare_metadata(ctx, [Base.metadata, SecurityBase.metadata]) == []
        assert {
            "ck_applications_company_not_blank",
            "ck_applications_role_not_blank",
            "ck_applications_status_domain",
            "ck_applications_level_domain",
            "ck_applications_classification_domain",
            "ck_applications_salary_metadata",
            "ck_applications_legacy_pair",
        } <= {
            item["name"]
            for item in inspector.get_check_constraints("applications", schema="careertrack")
        }
        assert len(inspector.get_indexes("applications", schema="careertrack")) >= 3


def test_f02_crud_and_new_connection(postgres, session):
    owner = user(session)
    row = application(owner, notes="ação, revisão\nlinha")
    session.add(row)
    session.commit()
    identity = row.id
    assert row.status == "Candidatado" and row.classification is None and row.level is None
    assert not any(
        (
            row.had_response,
            row.had_test,
            row.had_hr,
            row.had_technical,
            row.had_final,
            row.had_offer,
        )
    )
    assert row.created_at.tzinfo is not None
    created, updated = row.created_at, row.updated_at
    row.status = "Oferta"
    session.commit()
    session.refresh(row)
    assert row.version == 2 and row.created_at == created and row.updated_at >= updated
    fresh = sa.create_engine(postgres.runtime_url)
    with Session(fresh) as other:
        set_owner(other, owner)
        saved = other.get(Application, identity)
        assert saved.notes == "ação, revisão\nlinha" and saved.status == "Oferta"
        other.delete(saved)
        other.commit()
        assert other.get(Application, identity) is None
    fresh.dispose()


@pytest.mark.parametrize(
    "field,value",
    [
        ("company", " "),
        ("role", ""),
        ("level", "Invalid"),
        ("status", "Invalid"),
        ("classification", "Z"),
        ("work_mode", "Invalid"),
        ("employment_type", "Invalid"),
        ("version", 0),
        ("notes", "x" * 5001),
        ("company", "x" * 201),
        ("legacy_source", "source-without-id"),
        ("legacy_id", 10),
    ],
)
def test_f03_reject_bad_fields(session, field, value):
    owner = user(session)
    # Raw SQL is necessary to prove constraints independently of ORM version generation.
    values = {
        "id": uuid4(),
        "owner_id": owner,
        "company": "Demo",
        "role": "Demo",
        "application_date": date(2026, 1, 1),
        field: value,
    }
    with pytest.raises(DBAPIError):
        session.execute(sa.insert(Application.__table__).values(**values))
        session.commit()
    session.rollback()
    assert session.scalar(sa.select(sa.func.count()).select_from(Application)) == 0


@pytest.mark.parametrize(
    "values",
    [
        {"salary_min": -1},
        {"salary_min": 2, "salary_max": 1, "currency": "BRL", "salary_period": "mês"},
        {"salary_min": 1},
        {"currency": "BRL"},
        {"salary_min": 1, "currency": "brl", "salary_period": "mês"},
        {"salary_min": 1, "currency": "BRL", "salary_period": "Invalid"},
    ],
)
def test_f04_salary_consistency(session, values):
    owner = user(session)
    session.add(application(owner, **values))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_f05_duplicate_policy_and_legacy_key(session):
    owner = user(session)
    session.add_all([application(owner), application(owner)])
    session.commit()  # Recandidatures are valid; no UNIQUE(company, role).
    session.add(application(owner, legacy_id=1, legacy_source="synthetic"))
    session.commit()
    session.add(application(owner, legacy_id=1, legacy_source="synthetic"))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_f06_event_owner_fk_and_cascade(session):
    a, b = user(session), user(session)
    set_owner(session, a)
    row = application(a)
    session.add(row)
    session.commit()
    set_owner(session, b)
    session.add(ApplicationEvent(application_id=row.id, owner_id=b, event_type="import_marker"))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()
    set_owner(session, a)
    event = ApplicationEvent(application_id=row.id, owner_id=a, event_type="import_marker")
    session.add(event)
    session.commit()
    assert event.effective_at is None  # No invented date for an old milestone.
    session.delete(row)
    session.commit()
    assert session.scalar(sa.select(sa.func.count()).select_from(ApplicationEvent)) == 0


def test_f07_event_shape_and_domains(session):
    owner = user(session)
    row = application(owner)
    session.add(row)
    session.commit()
    for values in [
        {"event_type": "Invalid"},
        {"event_type": "status_change"},
        {"event_type": "offer", "new_status": "Invalid"},
    ]:
        session.add(ApplicationEvent(application_id=row.id, owner_id=owner, **values))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
    session.add(
        ApplicationEvent(
            application_id=row.id,
            owner_id=owner,
            event_type="status_change",
            old_status="Candidatado",
            new_status="Oferta",
            effective_at=datetime.now(UTC),
        )
    )
    session.commit()


@pytest.mark.parametrize("goal", [0, -1, 10001])
def test_f08_preference_domain(session, goal):
    owner = user(session)
    session.add(UserPreference(owner_id=owner, campaign_goal=goal))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_f09_required_fk_preferences_defaults(session, postgres):
    nonexistent = uuid4()
    set_owner(session, nonexistent)
    session.add(application(nonexistent))
    with pytest.raises(DBAPIError):
        session.commit()
    session.rollback()
    # Active-profile RLS rejects this before the FK. Verify FK independently
    # through the restricted offline restore role, which has an explicit policy.
    with pytest.raises(IntegrityError) as missing_fk:
        with postgres.restore.begin() as c:
            c.execute(
                sa.insert(Application).values(
                    id=uuid4(),
                    owner_id=nonexistent,
                    company="Synthetic",
                    role="Demo",
                    application_date=date(2026, 1, 1),
                )
            )
    assert missing_fk.value.orig.sqlstate == "23503"
    owner = user(session)
    pref = UserPreference(owner_id=owner)
    session.add(pref)
    session.commit()
    assert (pref.campaign_goal, pref.timezone, pref.locale) == (80, "America/Sao_Paulo", "pt-BR")
    # Offline fixture removes an account; runtime intentionally has no profile DELETE grant.
    with session.info["cardinality_audit_engine"].begin() as c:
        c.execute(sa.delete(AppUser).where(AppUser.id == owner))
    session.expire_all()
    assert session.get(UserPreference, owner) is None

    with postgres.restore.connect() as c:
        assert (
            c.scalar(
                sa.select(sa.func.count())
                .select_from(UserPreference)
                .where(UserPreference.owner_id == owner)
            )
            == 0
        )


def test_f10_rollback_unit_of_work(postgres):
    db = Database(postgres.runtime_url)
    owner = uuid4()
    with pytest.raises(RuntimeError):
        with db.transaction() as s:
            set_owner(s, owner)
            s.add(AppUser(id=owner))
            s.flush()
            raise RuntimeError("synthetic interruption")
    with db.transaction() as s:
        set_owner(s, owner)
        assert s.get(AppUser, owner) is None
    db.dispose()


def test_f11_optimistic_conflict(postgres, session):
    owner = user(session)
    row = application(owner)
    session.add(row)
    session.commit()
    with Session(postgres.runtime) as other:
        stale = other.get(Application, row.id)
        row.status = "Oferta"
        session.commit()
        stale.status = "Rejeitado"
        with pytest.raises(StaleDataError):
            other.commit()


def test_f12_actual_runtime_role(postgres):
    db = Database(postgres.runtime_url)
    db.check_runtime_role()
    with db.engine.connect() as c:
        assert c.execute(sa.text("SELECT current_user")).scalar_one() == "ct_runtime"
        assert not c.execute(
            sa.text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user")
        ).scalar_one()
    db.dispose()
    migrator = Database(postgres.migration_url)
    with pytest.raises(RuntimeError):
        migrator.check_runtime_role()
    migrator.dispose()


def test_f13_factory_routes_and_safe_error(postgres):
    app = create_app("testing", {"DATABASE_URL": postgres.runtime_url})
    assert app.test_client().get("/health/live").json["status"] == "ok"
    assert app.test_client().get("/health/ready").status_code == 200
    assert app.test_client().get("/applications").status_code == 404
    stream = io.StringIO()
    app.logger.handlers[0].setStream(stream)
    app.extensions["careertrack_db"].check_runtime_role = lambda: (_ for _ in ()).throw(
        RuntimeError("SECRET postgres://private + user notes")
    )
    response = app.test_client().get("/health/ready")
    assert response.status_code == 503 and len(response.json["correlation_id"]) == 32
    assert "SECRET" not in response.text + stream.getvalue()
    assert "postgres://" not in response.text + stream.getvalue()
    assert response.headers["Cache-Control"] == "no-store"
    app.extensions["careertrack_db"].dispose()


def test_f14_production_config():
    base = {"DATABASE_URL": "postgresql+psycopg://ct_runtime@db.example.invalid/app"}
    for override in [
        {},
        base,
        base | {"SECRET_KEY": "x" * 40},
        {"DATABASE_URL": "sqlite:///jobs.db"},
    ]:
        with pytest.raises(ConfigurationError):
            create_app("production", override)
    app = create_app(
        "production",
        base
        | {
            "SECRET_KEY": "a-secure-test-secret-long-enough-12345",
            "DATABASE_URL": base["DATABASE_URL"] + "?sslmode=verify-full&sslrootcert=/tmp/ca.pem",
        },
    )
    with pytest.raises(ConfigurationError):
        create_app(
            "production",
            {
                "DATABASE_URL": app.config["DATABASE_URL"],
                "SECRET_KEY": "REPLACE_WITH_A_REAL_SECRET_NOT_THIS_EXAMPLE",
            },
        )
    assert app.config["SESSION_COOKIE_HTTPONLY"] and app.config["SESSION_COOKIE_SECURE"]
    app.extensions["careertrack_db"].dispose()
    with pytest.raises(ConfigurationError):
        create_app("testing", {"DATABASE_URL": "postgresql+psycopg://postgres@localhost/app"})


def test_f15_log_allowlist():
    record = logging.LogRecord("test", logging.ERROR, "", 0, "password=%s", ("SECRET",), None)
    formatted = SafeFormatter().format(record)
    assert "SECRET" not in formatted and "password" not in formatted
    assert json.loads(formatted)["event"] == "application_error"


def test_f17_raw_timestamp_trigger(postgres, session):
    owner = user(session)
    row = application(owner)
    session.add(row)
    session.commit()
    old = row.updated_at
    with postgres.runtime.begin() as c:
        c.execute(
            sa.update(Application).where(Application.id == row.id).values(company="Demo Nova")
        )
    session.refresh(row)
    assert row.updated_at > old


def test_f18_factory_isolation(postgres):
    one = create_app("testing", {"DATABASE_URL": postgres.runtime_url})
    two = create_app("testing", {"DATABASE_URL": postgres.runtime_url})
    assert one.extensions["careertrack_db"] is not two.extensions["careertrack_db"]
    one.extensions["careertrack_db"].dispose()
    assert two.test_client().get("/health/ready").status_code == 200
    two.extensions["careertrack_db"].dispose()


def test_f19_private_cluster_permissions(postgres):
    assert postgres.private_dir.stat().st_mode & 0o777 == 0o700
    assert (postgres.private_dir / "data").stat().st_mode & 0o777 == 0o700
    assert (postgres.private_dir / "socket").stat().st_mode & 0o777 == 0o700


def test_f20_runtime_cannot_ddl(postgres):
    with pytest.raises(DBAPIError):
        with postgres.runtime.begin() as c:
            c.execute(sa.text("CREATE TABLE careertrack.forbidden(id integer)"))


def test_f16_migration_cycle(postgres, tmp_path, monkeypatch):
    # Runs after normal tests; only the disposable database can be downgraded.
    postgres.runtime.dispose()
    migrate(postgres.migration_url, "base", downgrade=True)
    with postgres.migrator.connect() as c:
        assert "careertrack" not in sa.inspect(c).get_schema_names()
    import shutil

    from alembic import command
    from alembic.config import Config
    from conftest import ROOT

    broken_scripts = tmp_path / "broken_migrations"
    shutil.copytree(ROOT / "migrations", broken_scripts)
    revision = broken_scripts / "versions" / "0001_foundation.py"
    revision.write_text(
        revision.read_text().replace(
            "    op.create_table(",
            '    raise RuntimeError("synthetic migration failure")\n    op.create_table(',
            1,
        )
    )
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(broken_scripts))
    monkeypatch.setenv("CAREERTRACK_MIGRATION_URL", postgres.migration_url)
    with pytest.raises(RuntimeError, match="synthetic migration failure"):
        command.upgrade(config, "head")
    with postgres.migrator.connect() as c:
        assert "careertrack" not in sa.inspect(c).get_schema_names()
    migrate(postgres.migration_url)
    migrate(postgres.migration_url)  # upgrade head is repeatable, no duplicate tables.
    with postgres.migrator.connect() as c:
        assert c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0006_privacy_ledger"
        )
        assert len(sa.inspect(c).get_table_names(schema="careertrack")) == 6

    # All operational grants are rebuilt offline after schema recreation.
    from careertrack.roles import grant_roles

    with postgres.migrator.begin() as c:
        grant_roles(c)
