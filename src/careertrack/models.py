"""PostgreSQL physical model. No data or schema changes occur on import."""

import uuid
from datetime import date, datetime
from decimal import Decimal

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .domain import (
    CLASSIFICATIONS,
    EMPLOYMENT_TYPES,
    EVENT_TYPES,
    LEVELS,
    SALARY_PERIODS,
    STATUSES,
    WORK_MODES,
)
from .money import CURRENCY_CODES

SCHEMA = "careertrack"


class Base(DeclarativeBase):
    metadata = sa.MetaData(
        schema=SCHEMA,
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_name)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        },
    )


def domain_check(column, values, name):
    literals = ", ".join("'" + value.replace("'", "''") + "'" for value in values)
    return sa.CheckConstraint(f"{column} IN ({literals})", name=name)


class Timestamps:
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )


class AppUser(Timestamps, Base):
    __tablename__ = "app_users"
    __table_args__ = (
        domain_check("state", ("active", "blocked", "deletion_pending"), "state_domain"),
        sa.CheckConstraint(
            "display_name IS NULL OR length(btrim(display_name)) > 0", name="display_name_not_blank"
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    display_name: Mapped[str | None] = mapped_column(sa.String(100))
    state: Mapped[str] = mapped_column(sa.String(30), server_default="active")


class Application(Timestamps, Base):
    __tablename__ = "applications"
    __table_args__ = (
        sa.UniqueConstraint("id", "owner_id", name="uq_application_id_owner"),
        sa.UniqueConstraint("owner_id", "legacy_source", "legacy_id", name="uq_legacy_origin"),
        sa.CheckConstraint("length(btrim(company)) > 0", name="company_not_blank"),
        sa.CheckConstraint("length(btrim(role)) > 0", name="role_not_blank"),
        domain_check("status", STATUSES, "status_domain"),
        domain_check("level", LEVELS, "level_domain"),
        domain_check("classification", CLASSIFICATIONS, "classification_domain"),
        domain_check("work_mode", WORK_MODES, "work_mode_domain"),
        domain_check("employment_type", EMPLOYMENT_TYPES, "employment_type_domain"),
        domain_check("salary_period", SALARY_PERIODS, "salary_period_domain"),
        sa.CheckConstraint("salary_min >= 0 AND salary_max >= 0", name="salary_nonnegative"),
        sa.CheckConstraint(
            "salary_min IS NULL OR salary_max IS NULL OR salary_max >= salary_min",
            name="salary_order",
        ),
        sa.CheckConstraint(
            "(salary_min IS NULL AND salary_max IS NULL AND currency IS NULL "
            "AND salary_period IS NULL) OR ((salary_min IS NOT NULL OR "
            "salary_max IS NOT NULL) AND currency ~ '^[A-Z]{3}$' AND "
            "currency IS NOT NULL AND salary_period IS NOT NULL)",
            name="salary_metadata",
        ),
        domain_check("currency", CURRENCY_CODES, "currency_domain"),
        sa.CheckConstraint(
            "(salary_min IS NULL OR (salary_min NOT IN ('NaN'::numeric, 'Infinity'::numeric, "
            "'-Infinity'::numeric) AND salary_min <= 999999999999.99 AND scale(salary_min) <= 2)) "
            "AND (salary_max IS NULL OR (salary_max NOT IN ('NaN'::numeric, 'Infinity'::numeric, "
            "'-Infinity'::numeric) AND salary_max <= 999999999999.99 AND scale(salary_max) <= 2))",
            name="salary_storage",
        ),
        sa.CheckConstraint(
            "(legacy_source_fingerprint IS NULL AND legacy_target_fingerprint IS NULL) OR "
            "(legacy_source_fingerprint ~ '^[0-9a-f]{64}$' AND "
            "legacy_target_fingerprint ~ '^[0-9a-f]{64}$' AND "
            "legacy_source_fingerprint IS NOT NULL AND legacy_target_fingerprint IS NOT NULL "
            "AND legacy_id IS NOT NULL AND legacy_source IS NOT NULL)",
            name="legacy_fingerprints",
        ),
        sa.CheckConstraint("notes IS NULL OR length(notes) <= 5000", name="notes_length"),
        sa.CheckConstraint("version >= 1", name="version_positive"),
        sa.CheckConstraint(
            "(legacy_id IS NULL AND legacy_source IS NULL) OR "
            "(legacy_id IS NOT NULL AND legacy_id > 0 AND legacy_source IS NOT NULL AND "
            "length(btrim(legacy_source)) > 0)",
            name="legacy_pair",
        ),
        sa.Index("ix_app_owner_date", "owner_id", sa.desc("application_date"), "id"),
        sa.Index("ix_app_owner_status", "owner_id", "status"),
        sa.Index(
            "ix_app_pending",
            "owner_id",
            "next_action_date",
            postgresql_where=sa.text("archived_at IS NULL"),
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), sa.ForeignKey(f"{SCHEMA}.app_users.id", ondelete="CASCADE")
    )
    company: Mapped[str] = mapped_column(sa.String(200))
    role: Mapped[str] = mapped_column(sa.String(200))
    level: Mapped[str | None] = mapped_column(sa.String(30))
    professional_area: Mapped[str | None] = mapped_column(sa.String(100))
    application_date: Mapped[date] = mapped_column(sa.Date)
    platform: Mapped[str | None] = mapped_column(sa.String(100))
    classification: Mapped[str | None] = mapped_column(sa.String(1))
    status: Mapped[str] = mapped_column(sa.String(40), server_default="Candidatado")
    contact_made: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    vacancy_url: Mapped[str | None] = mapped_column(sa.String(2048))
    notes: Mapped[str | None] = mapped_column(sa.Text)
    work_mode: Mapped[str | None] = mapped_column(sa.String(30))
    employment_type: Mapped[str | None] = mapped_column(sa.String(30))
    location: Mapped[str | None] = mapped_column(sa.String(100))
    salary_min: Mapped[Decimal | None] = mapped_column(sa.Numeric())
    salary_max: Mapped[Decimal | None] = mapped_column(sa.Numeric())
    currency: Mapped[str | None] = mapped_column(sa.String(3))
    salary_period: Mapped[str | None] = mapped_column(sa.String(10))
    next_action: Mapped[str | None] = mapped_column(sa.String(300))
    next_action_date: Mapped[date | None] = mapped_column(sa.Date)
    archived_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version: Mapped[int] = mapped_column(sa.Integer, server_default="1")
    legacy_id: Mapped[int | None] = mapped_column(sa.BigInteger)
    legacy_source: Mapped[str | None] = mapped_column(sa.String(64))
    legacy_source_fingerprint: Mapped[str | None] = mapped_column(sa.String(64))
    legacy_target_fingerprint: Mapped[str | None] = mapped_column(sa.String(64))
    had_response: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    had_test: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    had_hr: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    had_technical: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    had_final: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    had_offer: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    __mapper_args__ = {"version_id_col": version}


class ApplicationEvent(Base):
    __tablename__ = "application_events"
    __table_args__ = (
        sa.ForeignKeyConstraint(
            ["application_id", "owner_id"],
            [f"{SCHEMA}.applications.id", f"{SCHEMA}.applications.owner_id"],
            ondelete="CASCADE",
        ),
        domain_check("event_type", EVENT_TYPES, "event_type_domain"),
        domain_check("old_status", STATUSES, "old_status_domain"),
        domain_check("new_status", STATUSES, "new_status_domain"),
        sa.CheckConstraint("notes IS NULL OR length(notes) <= 1000", name="notes_length"),
        sa.CheckConstraint(
            "event_type <> 'status_change' OR "
            "(old_status IS NOT NULL AND new_status IS NOT NULL AND "
            "old_status <> new_status AND effective_at IS NOT NULL)",
            name="status_event_shape",
        ),
        sa.Index("ix_event_timeline", "application_id", "effective_at", "recorded_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    event_type: Mapped[str] = mapped_column(sa.String(40))
    old_status: Mapped[str | None] = mapped_column(sa.String(40))
    new_status: Mapped[str | None] = mapped_column(sa.String(40))
    effective_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    recorded_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )
    notes: Mapped[str | None] = mapped_column(sa.Text)


class UserPreference(Timestamps, Base):
    __tablename__ = "user_preferences"
    __table_args__ = (
        sa.CheckConstraint("campaign_goal BETWEEN 1 AND 10000", name="goal_range"),
        sa.CheckConstraint("length(btrim(timezone)) > 0", name="timezone_not_blank"),
        sa.CheckConstraint("locale = 'pt-BR'", name="locale_domain"),
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        sa.ForeignKey(f"{SCHEMA}.app_users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    campaign_goal: Mapped[int] = mapped_column(sa.Integer, server_default="80")
    timezone: Mapped[str] = mapped_column(sa.String(64), server_default="America/Sao_Paulo")
    locale: Mapped[str] = mapped_column(sa.String(10), server_default="pt-BR")


class IdentityBinding(Base):
    __tablename__ = "identity_bindings"
    __table_args__ = (
        sa.UniqueConstraint("issuer", "subject", name="uq_identity_issuer_subject"),
        sa.CheckConstraint("user_id = subject", name="subject_matches_user"),
        sa.CheckConstraint("length(btrim(issuer)) > 0", name="issuer_not_blank"),
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        sa.ForeignKey(f"{SCHEMA}.app_users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    issuer: Mapped[str] = mapped_column(sa.String(255))
    subject: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )


class DeletionRequest(Base):
    __tablename__ = "deletion_requests"
    __table_args__ = (
        sa.CheckConstraint(
            "(state='pending' AND confirmed_at IS NULL AND receipt_digest IS NULL) OR "
            "(state='external_confirmed' AND confirmed_at IS NOT NULL "
            "AND receipt_digest ~ '^[0-9a-f]{64}$' "
            "AND receipt_digest IS NOT NULL)",
            name="state_shape",
        ),
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    state: Mapped[str] = mapped_column(sa.String(30), server_default="pending")
    requested_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )
    confirmed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    receipt_digest: Mapped[str | None] = mapped_column(sa.String(64))
