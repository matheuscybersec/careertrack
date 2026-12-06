"""Owner data lifecycle, with external identity deletion explicitly pending/offline."""

import re
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from uuid import UUID

import sqlalchemy as sa

from .models import Application, ApplicationEvent, AppUser, DeletionRequest, UserPreference


class PrivacyDenied(Exception):
    def __init__(self):
        super().__init__("Operação de privacidade não autorizada.")


def serial(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (Decimal, UUID)):
        return str(value)
    return value


class PrivacyService:
    def __init__(self, authorization, sessions):
        self.authorization = authorization
        self.sessions = sessions

    def export_own(self, context):
        # Own data only; no credentials, identity binding, fingerprints or SID.
        with self.authorization.transaction(context) as scope:
            profile = scope.get(AppUser, context.user_id)
            pref = scope.get(UserPreference, context.user_id)

            def rows(model, excluded):
                return [
                    {
                        c.name: serial(getattr(row, c.name))
                        for c in model.__table__.columns
                        if c.name not in excluded
                    }
                    for row in scope.rows(model)
                ]

            return {
                "format": "careertrack-own-data-v1",
                "profile": {"display_name": profile.display_name},
                "preferences": {
                    "campaign_goal": pref.campaign_goal,
                    "timezone": pref.timezone,
                    "locale": pref.locale,
                },
                "applications": rows(
                    Application,
                    {
                        "owner_id",
                        "legacy_id",
                        "legacy_source",
                        "legacy_source_fingerprint",
                        "legacy_target_fingerprint",
                    },
                ),
                "events": rows(ApplicationEvent, {"owner_id"}),
            }

    def archive(self, context, application_id):
        with self.authorization.transaction(context) as scope:
            scope.edit(Application, application_id, {"archived_at": datetime.now(UTC)})

    def delete_application(self, context, application_id):
        with self.authorization.transaction(context) as scope:
            scope.remove(Application, application_id)

    def request_account_deletion(self, context):
        now = datetime.now(UTC)
        authenticated = getattr(context, "authenticated_at", None)
        if (
            not isinstance(authenticated, datetime)
            or authenticated.tzinfo is None
            or authenticated > now
            or now - authenticated > timedelta(minutes=5)
        ):
            raise PrivacyDenied()
        with self.authorization.transaction(context) as scope:
            profile = scope.get(AppUser, context.user_id)
            # This is the same authorized transaction and owner, never browser-supplied.
            session = scope._session
            session.execute(sa.insert(DeletionRequest.__table__).values(owner_id=context.user_id))
            session.execute(sa.delete(Application).where(Application.owner_id == context.user_id))
            session.execute(
                sa.delete(UserPreference).where(UserPreference.owner_id == context.user_id)
            )
            profile.display_name = None
            profile.state = "deletion_pending"
            session.flush()
        result = {
            "status": "deletion_pending",
            "local_business_data_deleted": True,
            "external_identity_deleted": False,
            "sessions_revoked": False,
        }
        try:
            self.sessions.revoke_owner(context)
            result["sessions_revoked"] = True
        except sa.exc.SQLAlchemyError:
            # Domain pending is already committed and denies every request/login.
            # Offline operator retries revocation; never reactivate account on failure.
            pass
        return result


def confirm_external_deletion(engine, *, owner_id, confirmed, receipt_digest):
    """OFFLINE operator attestation only. No Auth Admin API or automatic remote deletion.

    Responsible confirms completion in provider console, then records minimum digest.
    This API has no HTTP route and requires a separate ct_privacy_admin credential.
    """
    if confirmed is not True or not re.fullmatch(r"[0-9a-f]{64}", receipt_digest or ""):
        raise PrivacyDenied()
    owner = UUID(str(owner_id))
    with engine.begin() as c:
        if c.scalar(sa.text("SELECT current_user")) != "ct_privacy_admin":
            raise PrivacyDenied()
        # Serializes administrative confirmations; completed rows are not UPDATE-visible.
        c.execute(
            sa.text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": int.from_bytes(owner.bytes[:8], "big", signed=True)},
        )
        request = (
            c.execute(sa.select(DeletionRequest.__table__).where(DeletionRequest.owner_id == owner))
            .mappings()
            .first()
        )
        if request is None:
            raise PrivacyDenied()
        if request["state"] == "external_confirmed":
            return {"status": "external_confirmation_previously_recorded"}
        profile = (
            c.execute(sa.select(AppUser.__table__).where(AppUser.id == owner)).mappings().first()
        )
        if profile is None or profile["state"] != "deletion_pending":
            raise PrivacyDenied()
        c.execute(
            sa.update(DeletionRequest)
            .where(DeletionRequest.owner_id == owner)
            .values(
                state="external_confirmed",
                confirmed_at=datetime.now(UTC),
                receipt_digest=receipt_digest,
            )
        )
        c.execute(sa.delete(AppUser).where(AppUser.id == owner))
    return {"status": "external_confirmation_recorded", "local_profile_removed": True}
