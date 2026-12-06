"""A real disposable PostgreSQL cluster; never accepts an external DB URL."""

import importlib.util
import os
import subprocess
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import Session

from careertrack.roles import LOCAL_ROLES, grant_roles

ROOT = Path(__file__).resolve().parents[1]


FIXTURE_OWNER = ContextVar("synthetic_fixture_owner", default=None)


def set_owner(session, owner):
    # Synthetic setup only; no verifier bypass is installed in application code.
    FIXTURE_OWNER.set(owner)
    session.execute(
        sa.text("SELECT set_config('app.user_id', :owner, true)"),
        {"owner": str(owner) if owner else ""},
    )


@pytest.fixture(autouse=True)
def clear_fixture_owner():
    token = FIXTURE_OWNER.set(None)
    yield
    FIXTURE_OWNER.reset(token)


def migrate(url, revision="head", downgrade=False):
    config = Config(str(ROOT / "alembic.ini"))
    previous = os.environ.get("CAREERTRACK_MIGRATION_URL")
    os.environ["CAREERTRACK_MIGRATION_URL"] = url
    try:
        (command.downgrade if downgrade else command.upgrade)(config, revision)
    finally:
        if previous is None:
            os.environ.pop("CAREERTRACK_MIGRATION_URL", None)
        else:
            os.environ["CAREERTRACK_MIGRATION_URL"] = previous


@pytest.fixture(scope="session")
def postgres():
    # Locate binaries without importing pgserver's process manager or touching user runtime dirs.
    spec = importlib.util.find_spec("pgserver")
    binaries = Path(spec.origin).parent / "pginstall" / "bin"
    with tempfile.TemporaryDirectory(prefix="careertrack-f02a-") as temp:
        directory = Path(temp)
        directory.chmod(0o700)
        data = directory / "data"
        sock = directory / "socket"
        sock.mkdir(mode=0o700)
        subprocess.run(
            [
                str(binaries / "initdb"),
                "-D",
                str(data),
                "-U",
                "bootstrap",
                "--auth=trust",
                "--encoding=UTF8",
                "--locale=C.UTF-8",
            ],
            check=True,
            capture_output=True,
        )
        ctl = [str(binaries / "pg_ctl"), "-D", str(data)]
        subprocess.run(
            ctl
            + [
                "-l",
                str(directory / "postgres.log"),
                "-o",
                f"-F -k {sock} -c listen_addresses='' -c timezone=UTC",
                "-w",
                "start",
            ],
            check=True,
            capture_output=True,
        )

        def url(user, database="careertrack_test"):
            return sa.URL.create(
                "postgresql+psycopg", username=user, database=database, query={"host": str(sock)}
            ).render_as_string(hide_password=False)

        admin = sa.create_engine(url("bootstrap", "postgres"), isolation_level="AUTOCOMMIT")
        try:
            with admin.connect() as c:
                for role in LOCAL_ROLES:
                    c.execute(
                        sa.text(
                            f"CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS "
                            "NOINHERIT NOCREATEDB NOCREATEROLE"
                        )
                    )
                c.execute(sa.text("CREATE DATABASE careertrack_test OWNER ct_migrator"))
            migration_url = url("ct_migrator")
            migrate(migration_url)
            migration_engine = sa.create_engine(migration_url)
            with migration_engine.begin() as c:
                grant_roles(c)
            security = sa.create_engine(url("ct_session"), hide_parameters=True, pool_size=2)
            runtime = sa.create_engine(url("ct_runtime"), hide_parameters=True, pool_size=2)
            raw_runtime = sa.create_engine(
                url("ct_runtime"), hide_parameters=True, pool_size=2, max_overflow=0
            )
            importer = sa.create_engine(url("ct_importer"), hide_parameters=True)
            backup = sa.create_engine(url("ct_backup"), hide_parameters=True)
            restore = sa.create_engine(url("ct_restore"), hide_parameters=True)
            privacy = sa.create_engine(url("ct_privacy_admin"), hide_parameters=True)

            @sa.event.listens_for(runtime, "begin")
            def synthetic_fixture_context(connection):
                owner = FIXTURE_OWNER.get()
                connection.exec_driver_sql(
                    "SELECT set_config('app.user_id', %s, true)", (str(owner) if owner else "",)
                )

            @contextmanager
            def restore_database():
                name = "careertrack_test_restore_" + uuid4().hex[:8]
                with admin.connect() as c:
                    c.execute(sa.text(f"CREATE DATABASE {name} OWNER ct_migrator"))
                target_migration = url("ct_migrator", name)
                target_engine = sa.create_engine(target_migration, hide_parameters=True)
                result = {
                    role: sa.create_engine(url(role, name), hide_parameters=True)
                    for role in ("ct_runtime", "ct_restore", "ct_session", "ct_backup")
                }
                try:
                    migrate(target_migration)
                    with target_engine.begin() as c:
                        grant_roles(c)
                    yield SimpleNamespace(
                        runtime=result["ct_runtime"],
                        restore=result["ct_restore"],
                        security=result["ct_session"],
                        backup=result["ct_backup"],
                        migrator=target_engine,
                    )
                finally:
                    for item in result.values():
                        item.dispose()
                    target_engine.dispose()
                    with admin.connect() as c:
                        c.execute(sa.text(f"DROP DATABASE {name} WITH(FORCE)"))

            yield SimpleNamespace(
                runtime=runtime,
                raw_runtime=raw_runtime,
                restore_database=restore_database,
                importer=importer,
                backup=backup,
                restore=restore,
                privacy=privacy,
                importer_url=url("ct_importer"),
                backup_url=url("ct_backup"),
                restore_url=url("ct_restore"),
                security=security,
                security_url=url("ct_session"),
                migrator=migration_engine,
                migration_url=migration_url,
                runtime_url=url("ct_runtime"),
                binaries=binaries,
                private_dir=directory,
            )
            for engine in (raw_runtime, importer, backup, restore, privacy):
                engine.dispose()
            security.dispose()
            runtime.dispose()
            migration_engine.dispose()
        finally:
            admin.dispose()
            subprocess.run(ctl + ["-m", "fast", "-w", "stop"], check=True, capture_output=True)


@pytest.fixture
def session(postgres):
    # All business data assertions run as the non-owner runtime role, not bootstrap/migrator.
    with postgres.migrator.begin() as c:
        c.execute(sa.text("DELETE FROM careertrack.deletion_requests"))
        c.execute(sa.text("DELETE FROM careertrack.app_users"))
    with Session(postgres.runtime, expire_on_commit=False) as s:
        s.info["cardinality_audit_engine"] = postgres.migrator
        yield s
        s.rollback()
