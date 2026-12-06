"""Persistent encrypted Auth state. Roles/grants are offline operator work, not app startup."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_auth_sessions"
down_revision = "0003_identity_foundation"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE SCHEMA careertrack_security")
    op.execute("REVOKE ALL ON SCHEMA careertrack_security FROM PUBLIC")
    op.create_table(
        "login_transactions",
        sa.Column("handle_hash", sa.String(64), primary_key=True),
        sa.Column("sealed", sa.Text, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        schema="careertrack_security",
    )
    op.create_table(
        "server_sessions",
        sa.Column("sid_hash", sa.String(64), primary_key=True),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sealed", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        schema="careertrack_security",
    )
    op.create_index(
        "ix_session_owner", "server_sessions", ["owner_id"], schema="careertrack_security"
    )
    op.create_table(
        "auth_rate_limits",
        sa.Column("key_hash", sa.String(64), primary_key=True),
        sa.Column("bucket", sa.BigInteger, primary_key=True),
        sa.Column("hits", sa.Integer, nullable=False),
        schema="careertrack_security",
    )


def downgrade():
    if (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT EXISTS(SELECT 1 FROM careertrack_security.server_sessions) OR "
                "EXISTS(SELECT 1 FROM careertrack_security.login_transactions)"
            )
        )
        .scalar_one()
    ):
        raise RuntimeError("Downgrade exige revisão do armazenamento de autenticação.")
    for table in ("auth_rate_limits", "server_sessions", "login_transactions"):
        op.drop_table(table, schema="careertrack_security")
    op.execute("DROP SCHEMA careertrack_security")
