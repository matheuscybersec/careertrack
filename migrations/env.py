"""Migrations use an explicit offline credential, never the runtime URL."""

import os

import sqlalchemy as sa
from alembic import context

from careertrack.models import Base
from careertrack.security_models import SecurityBase

url = os.environ.get("CAREERTRACK_MIGRATION_URL")
if not url or sa.engine.make_url(url).drivername != "postgresql+psycopg":
    raise RuntimeError("Configure CAREERTRACK_MIGRATION_URL para PostgreSQL.")

version_schema = os.environ.get("CAREERTRACK_ALEMBIC_VERSION_SCHEMA", "public")
if version_schema not in {"public", "careertrack_meta"}:
    raise RuntimeError("Schema de versão não permitido.")

if context.is_offline_mode():
    context.configure(
        url=url,
        version_table_schema=version_schema,
        target_metadata=[Base.metadata, SecurityBase.metadata],
        literal_binds=True,
        include_schemas=True,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = sa.create_engine(url, poolclass=sa.pool.NullPool, hide_parameters=True)
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            version_table_schema=version_schema,
            target_metadata=[Base.metadata, SecurityBase.metadata],
            include_schemas=True,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()
