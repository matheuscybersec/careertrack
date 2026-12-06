"""Minimal deletion ledger, not a false promise of remote identity deletion."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0006_privacy_ledger"
down_revision = "0005_owner_rls"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "deletion_requests",
        sa.Column("owner_id", UUID(as_uuid=True), primary_key=True),
        sa.Column("state", sa.String(30), nullable=False, server_default="pending"),
        sa.Column(
            "requested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("confirmed_at", sa.DateTime(timezone=True)),
        sa.Column("receipt_digest", sa.String(64)),
        sa.CheckConstraint(
            "(state='pending' AND confirmed_at IS NULL AND receipt_digest IS NULL) OR "
            "(state='external_confirmed' AND confirmed_at IS NOT NULL "
            "AND receipt_digest ~ '^[0-9a-f]{64}$' "
            "AND receipt_digest IS NOT NULL)",
            name=op.f("ck_deletion_requests_state_shape"),
        ),
        schema="careertrack",
    )
    op.execute("ALTER TABLE careertrack.deletion_requests ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE careertrack.deletion_requests FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY owner_read ON careertrack.deletion_requests FOR SELECT "
        "TO ct_runtime,ct_importer USING(owner_id=careertrack.current_owner())"
    )
    op.execute(
        "CREATE POLICY owner_request ON careertrack.deletion_requests FOR INSERT "
        "TO ct_runtime WITH CHECK(owner_id=careertrack.current_owner() AND state='pending' "
        "AND confirmed_at IS NULL AND receipt_digest IS NULL)"
    )
    for role in ("ct_migrator", "ct_restore"):
        op.execute(
            f"CREATE POLICY {role}_offline ON careertrack.deletion_requests TO {role} "
            "USING(true) WITH CHECK(true)"
        )
    op.execute(
        "CREATE POLICY backup_read ON careertrack.deletion_requests "
        "FOR SELECT TO ct_backup USING(true)"
    )
    op.execute(
        "CREATE POLICY privacy_read ON careertrack.deletion_requests "
        "FOR SELECT TO ct_privacy_admin USING(true)"
    )
    op.execute(
        "CREATE POLICY privacy_confirm ON careertrack.deletion_requests FOR UPDATE "
        "TO ct_privacy_admin USING(state='pending') WITH CHECK(state='external_confirmed')"
    )


def downgrade():
    if (
        op.get_bind()
        .execute(sa.text("SELECT EXISTS(SELECT 1 FROM careertrack.deletion_requests)"))
        .scalar_one()
    ):
        raise RuntimeError("Downgrade exige revisão do ledger de exclusão.")
    op.drop_table("deletion_requests", schema="careertrack")
