"""Identity provisioning boundary; verified provider adapter lives in auth_provider."""

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol
from urllib.parse import urlsplit
from uuid import UUID

import sqlalchemy as sa

from .models import AppUser, DeletionRequest, IdentityBinding, UserPreference


class IdentityDenied(Exception):
    def __init__(self):
        super().__init__("Autenticação não autorizada.")


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedIdentity:
    """Trusted verifier output, never constructed from form/query/decoded-only JWT claims.

    This Python type is not cryptographic proof. Only a configured, trusted verifier
    may produce it. The provider adapter must verify before emitting this contract.
    """

    issuer: str
    subject: UUID
    provider_session_id: UUID
    expires_at: datetime


class IdentityVerifier(Protocol):
    def verify(self, assertion: str) -> VerifiedIdentity:
        """Verify signature, fixed issuer/audience, time, claims and provider session.

        Raise IdentityDenied on invalid credentials or provider failure. Do not log
        the assertion. A verifier instance must not share user token state.
        """
        ...


@dataclass(frozen=True, slots=True, repr=False)
class AuthContext:
    """Internal result only; not a session, HTTP credential or durable authorization."""

    user_id: UUID = field(repr=False)
    issuer: str = field(repr=False)
    subject: UUID = field(repr=False)
    provider_session_id: UUID = field(repr=False)
    verified_until: datetime = field(repr=False)
    authenticated_at: datetime | None = field(default=None, repr=False)


class IdentityService:
    def __init__(self, database, verifier: IdentityVerifier, *, expected_issuer: str):
        # Configuration comes from the operator, never from an untrusted JWT.
        parts = urlsplit(expected_issuer)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or parts.path != "/auth/v1"
            or len(expected_issuer) > 255
        ):
            raise ValueError("Emissor HTTPS fixo obrigatório.")
        self.database = database
        self.verifier = verifier
        self.expected_issuer = expected_issuer

    def authenticate(self, assertion: str) -> AuthContext:
        """Verify first, then atomically provision a local profile and preferences.

        No owner_id argument exists. Invalid/inactive/colliding identities have one
        public error. Infrastructure failures propagate to the app's safe handler.
        """
        if not isinstance(assertion, str) or not assertion or len(assertion) > 16384:
            raise IdentityDenied()
        identity = self.verifier.verify(assertion)
        if (
            type(identity) is not VerifiedIdentity
            or identity.issuer != self.expected_issuer
            or type(identity.subject) is not UUID
            or identity.subject.int == 0
            or type(identity.provider_session_id) is not UUID
            or identity.provider_session_id.int == 0
            or not isinstance(identity.expires_at, datetime)
            or identity.expires_at.tzinfo is None
            or identity.expires_at.utcoffset() is None
            or identity.expires_at <= datetime.now(UTC)
        ):
            raise IdentityDenied()
        # Stable signed int64 advisory key: concurrent first logins serialize even
        # before a row exists. Hash collisions only serialize unrelated identities.
        key = int.from_bytes(
            hashlib.sha256((self.expected_issuer + "\0" + str(identity.subject)).encode()).digest()[
                :8
            ],
            "big",
            signed=True,
        )
        with self.database.transaction() as session:
            session.execute(
                sa.text("SELECT set_config('app.user_id', :owner, true)"),
                {"owner": str(identity.subject)},
            )
            if session.get(DeletionRequest, identity.subject) is not None:
                raise IdentityDenied()
            session.execute(sa.text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})
            binding = session.scalar(
                sa.select(IdentityBinding)
                .where(
                    IdentityBinding.issuer == self.expected_issuer,
                    IdentityBinding.subject == identity.subject,
                )
                .with_for_update()
            )
            if binding is None:
                # Never adopt a pre-existing unbound profile on UUID coincidence.
                if session.get(AppUser, identity.subject) is not None:
                    raise IdentityDenied()
                user = AppUser(id=identity.subject)
                session.add(user)
                session.flush()
                session.add(
                    IdentityBinding(
                        user_id=user.id, issuer=self.expected_issuer, subject=identity.subject
                    )
                )
            else:
                user = session.scalar(
                    sa.select(AppUser).where(AppUser.id == binding.user_id).with_for_update()
                )
                if user is None or user.state != "active":
                    raise IdentityDenied()
            if session.get(UserPreference, user.id) is None:
                session.add(UserPreference(owner_id=user.id))
            session.flush()
            context = AuthContext(
                user.id,
                identity.issuer,
                identity.subject,
                identity.provider_session_id,
                identity.expires_at,
            )
        return context
