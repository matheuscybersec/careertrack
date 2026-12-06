"""Local identity binding and blocked state; no managed auth schema dependency."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_identity_foundation"
down_revision = "0002_legacy_integrity"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint(op.f("ck_app_users_state_domain"), "app_users", schema="careertrack")
    op.create_check_constraint(
        op.f("ck_app_users_state_domain"),
        "app_users",
        "state IN ('active', 'blocked', 'deletion_pending')",
        schema="careertrack",
    )
    op.create_table(
        "identity_bindings",
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("issuer", sa.String(255), nullable=False),
        sa.Column("subject", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("user_id", name="pk_identity_bindings"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["careertrack.app_users.id"],
            ondelete="CASCADE",
            name="fk_identity_bindings_user_id_app_users",
        ),
        sa.UniqueConstraint("issuer", "subject", name="uq_identity_issuer_subject"),
        sa.CheckConstraint(
            "user_id = subject", name=op.f("ck_identity_bindings_subject_matches_user")
        ),
        sa.CheckConstraint(
            "length(btrim(issuer)) > 0", name=op.f("ck_identity_bindings_issuer_not_blank")
        ),
        schema="careertrack",
    )


def downgrade():
    if (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT EXISTS(SELECT 1 FROM careertrack.identity_bindings) OR "
                "EXISTS(SELECT 1 FROM careertrack.app_users WHERE state='blocked')"
            )
        )
        .scalar_one()
    ):
        raise RuntimeError("Downgrade exige revisão das identidades e estados existentes.")
    op.drop_table("identity_bindings", schema="careertrack")
    op.drop_constraint(op.f("ck_app_users_state_domain"), "app_users", schema="careertrack")
    op.create_check_constraint(
        op.f("ck_app_users_state_domain"),
        "app_users",
        "state IN ('active', 'deletion_pending')",
        schema="careertrack",
    )
