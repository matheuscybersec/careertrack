"""Per-application engines and explicit transactional units of work."""

from contextlib import contextmanager

import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker


class Database:
    def __init__(self, url):
        self.engine = sa.create_engine(
            url,
            echo=False,
            hide_parameters=True,
            pool_size=2,
            max_overflow=0,
            pool_timeout=10,
            pool_pre_ping=True,
        )
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)

    @contextmanager
    def transaction(self):
        # Internal bootstrap API; private domain services use Authorization.transaction.
        with self.sessions.begin() as session:
            session.execute(sa.text("SET LOCAL statement_timeout='10s'"))
            session.execute(sa.text("SET LOCAL lock_timeout='3s'"))
            session.execute(sa.text("SET LOCAL idle_in_transaction_session_timeout='30s'"))
            yield session

    def check_runtime_role(self):
        with self.engine.connect() as connection:
            unsafe = connection.execute(
                sa.text("""
                SELECT current_user <> 'ct_runtime' OR r.rolsuper OR r.rolbypassrls
                    OR r.rolcreaterole OR r.rolcreatedb
                    OR has_schema_privilege(current_user,'careertrack_security','USAGE')
                    OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
                    OR EXISTS (SELECT 1 FROM pg_tables t
                        WHERE t.schemaname='careertrack' AND t.tableowner=current_user)
                    OR EXISTS (SELECT 1 FROM pg_namespace n
                        WHERE n.nspname='careertrack' AND n.nspowner=r.oid)
                FROM pg_roles r WHERE r.rolname=current_user
            """)
            ).scalar_one()
            for table in (
                "app_users",
                "applications",
                "application_events",
                "user_preferences",
                "identity_bindings",
                "deletion_requests",
            ):
                if (
                    connection.execute(
                        sa.text("SELECT to_regclass(:table)"), {"table": "careertrack." + table}
                    ).scalar_one()
                    is None
                ):
                    raise RuntimeError("Schema de fundação indisponível.")
            secure_tables = connection.execute(
                sa.text(
                    "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='careertrack' AND c.relkind='r' "
                    "AND c.relrowsecurity AND c.relforcerowsecurity"
                )
            ).scalar_one()
            if secure_tables != 6:
                raise RuntimeError("Políticas RLS obrigatórias indisponíveis.")
            if unsafe:
                raise RuntimeError("Papel de runtime não permitido.")

    def dispose(self):
        self.engine.dispose()
