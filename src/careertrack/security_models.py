"""Private security schema: separate engine/role from domain persistence."""

from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class SecurityBase(DeclarativeBase):
    metadata = sa.MetaData(schema="careertrack_security")


class LoginTransaction(SecurityBase):
    __tablename__ = "login_transactions"
    handle_hash: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    sealed: Mapped[str] = mapped_column(sa.Text)
    expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class ServerSession(SecurityBase):
    __tablename__ = "server_sessions"
    sid_hash: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    owner_id: Mapped[UUID] = mapped_column(sa.Uuid)
    sealed: Mapped[str] = mapped_column(sa.Text)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    absolute_expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    __table_args__ = (sa.Index("ix_session_owner", "owner_id"),)


class AuthRateLimit(SecurityBase):
    __tablename__ = "auth_rate_limits"
    key_hash: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    bucket: Mapped[int] = mapped_column(sa.BigInteger, primary_key=True)
    hits: Mapped[int] = mapped_column(sa.Integer)
