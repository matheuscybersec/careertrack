"""Central owner boundary for private service primitives; no domain CRUD HTTP API."""

from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa

from .identity import AuthContext, IdentityDenied
from .models import (
    Application,
    ApplicationEvent,
    AppUser,
    DeletionRequest,
    IdentityBinding,
    UserPreference,
)


class ResourceUnavailable(Exception):
    def __init__(self):
        super().__init__("Recurso não encontrado.")


MODELS = {
    AppUser: "id",
    Application: "owner_id",
    ApplicationEvent: "owner_id",
    UserPreference: "owner_id",
}
WRITABLE = {
    AppUser: {"display_name"},
    Application: {
        "company",
        "role",
        "status",
        "archived_at",
        "notes",
        "next_action",
        "next_action_date",
    },
    UserPreference: {"campaign_goal", "timezone", "locale"},
    ApplicationEvent: {"notes"},
}


class OwnerScope:
    def __init__(self, session, owner):
        self._session = session
        self._owner = owner

    def _query(self, model):
        if model not in MODELS:
            raise ResourceUnavailable()
        return sa.select(model).where(getattr(model, MODELS[model]) == self._owner)

    def rows(self, model):
        return list(self._session.scalars(self._query(model)))

    def get(self, model, resource_id):
        try:
            resource_id = UUID(str(resource_id))
        except (ValueError, TypeError, AttributeError):
            raise ResourceUnavailable() from None
        key = "owner_id" if model is UserPreference else "id"
        row = self._session.scalar(self._query(model).where(getattr(model, key) == resource_id))
        if row is None:
            raise ResourceUnavailable()
        return row

    def edit(self, model, resource_id, changes):
        if (
            model not in WRITABLE
            or not isinstance(changes, dict)
            or not changes.keys() <= WRITABLE[model]
        ):
            raise ResourceUnavailable()
        row = self.get(model, resource_id)
        for name, value in changes.items():
            setattr(row, name, value)
        self._session.flush()
        return row

    def remove(self, model, resource_id):
        if model not in {Application, ApplicationEvent}:
            raise ResourceUnavailable()
        row = self.get(model, resource_id)
        self._session.delete(row)
        self._session.flush()

    def application_count(self):
        return self._session.scalar(
            sa.select(sa.func.count())
            .select_from(Application)
            .where(Application.owner_id == self._owner)
        )


class Authorization:
    def __init__(self, database, issuer):
        self.database = database
        self.issuer = issuer

    @contextmanager
    def transaction(self, context):
        if (
            type(context) is not AuthContext
            or context.issuer != self.issuer
            or type(context.user_id) is not UUID
            or type(context.provider_session_id) is not UUID
            or not context.user_id.int
            or not context.provider_session_id.int
            or context.user_id != context.subject
            or not isinstance(context.verified_until, datetime)
            or context.verified_until.tzinfo is None
            or context.verified_until.utcoffset() is None
            or context.verified_until <= datetime.now(UTC)
        ):
            raise IdentityDenied()
        with self.database.transaction() as session:
            # Verified server identity only; RLS GUC is local to this transaction.
            session.execute(
                sa.text("SELECT set_config('app.user_id', :owner, true)"),
                {"owner": str(context.user_id)},
            )
            profile = session.scalar(
                sa.select(AppUser)
                .where(AppUser.id == context.user_id, AppUser.state == "active")
                .with_for_update()
            )
            binding = session.get(IdentityBinding, context.user_id)
            if (
                session.get(DeletionRequest, context.user_id) is not None
                or profile is None
                or binding is None
                or binding.issuer != self.issuer
                or binding.subject != context.subject
            ):
                raise IdentityDenied()
            yield OwnerScope(session, context.user_id)
