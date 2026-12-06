"""Offline local provisioning only. Never called by request handlers."""

import sqlalchemy as sa

LOCAL_ROLES = (
    "ct_migrator",
    "ct_runtime",
    "ct_session",
    "ct_importer",
    "ct_backup",
    "ct_restore",
    "ct_privacy_admin",
)
DOMAIN_TABLES = (
    "app_users",
    "applications",
    "application_events",
    "user_preferences",
    "identity_bindings",
    "deletion_requests",
)


def grant_roles(connection, version_schema="public"):
    if version_schema not in {"public", "careertrack_meta"}:
        raise ValueError("Schema de versão não permitido.")

    def sql(statement):
        connection.execute(sa.text(statement))

    domain_roles = "ct_runtime,ct_importer,ct_backup,ct_restore,ct_privacy_admin"
    all_consumers = "PUBLIC,ct_session," + domain_roles
    sql("REVOKE ALL ON SCHEMA careertrack FROM " + all_consumers)
    sql("REVOKE ALL ON SCHEMA careertrack_security FROM " + all_consumers)
    sql("REVOKE ALL ON ALL TABLES IN SCHEMA careertrack FROM " + all_consumers)
    sql("REVOKE ALL ON ALL TABLES IN SCHEMA careertrack_security FROM " + all_consumers)
    sql("GRANT USAGE ON SCHEMA careertrack TO " + domain_roles)
    sql("GRANT SELECT,INSERT ON careertrack.app_users TO ct_runtime")
    sql("GRANT UPDATE(id,display_name,state) ON careertrack.app_users TO ct_runtime")
    for table in ("applications", "application_events", "user_preferences"):
        sql(f"GRANT SELECT,INSERT,UPDATE,DELETE ON careertrack.{table} TO ct_runtime")
    sql("GRANT SELECT,INSERT ON careertrack.identity_bindings TO ct_runtime")
    sql("GRANT UPDATE(user_id) ON careertrack.identity_bindings TO ct_runtime")
    sql("GRANT SELECT ON careertrack.deletion_requests TO ct_runtime,ct_importer")
    sql("GRANT INSERT(owner_id) ON careertrack.deletion_requests TO ct_runtime")
    sql("GRANT SELECT ON careertrack.app_users,careertrack.applications TO ct_importer")
    sql("GRANT UPDATE(id) ON careertrack.app_users,careertrack.applications TO ct_importer")
    sql("GRANT INSERT ON careertrack.applications TO ct_importer")
    sql("GRANT SELECT ON ALL TABLES IN SCHEMA careertrack TO ct_backup")
    sql("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA careertrack TO ct_restore")
    sql(f"GRANT SELECT ON {version_schema}.alembic_version TO ct_backup,ct_restore")
    sql("GRANT SELECT,DELETE ON careertrack.app_users TO ct_privacy_admin")
    sql("GRANT SELECT ON careertrack.deletion_requests TO ct_privacy_admin")
    sql(
        "GRANT UPDATE(state,confirmed_at,receipt_digest) "
        "ON careertrack.deletion_requests TO ct_privacy_admin"
    )
    sql("GRANT USAGE ON SCHEMA careertrack_security TO ct_session")
    sql(
        "GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES "
        "IN SCHEMA careertrack_security TO ct_session"
    )
