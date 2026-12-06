"""Owner RLS/FORCE and immutable identities. Roles are created offline, never by web."""

from alembic import op

revision = "0005_owner_rls"
down_revision = "0004_auth_sessions"
branch_labels = None
depends_on = None
TABLES = {
    "app_users": "id",
    "applications": "owner_id",
    "application_events": "owner_id",
    "user_preferences": "owner_id",
    "identity_bindings": "user_id",
}
IMMUTABLE = {
    "app_users": ["id", "created_at"],
    "applications": ["id", "owner_id", "created_at"],
    "application_events": ["id", "owner_id", "application_id", "recorded_at"],
    "user_preferences": ["owner_id", "created_at"],
    "identity_bindings": ["user_id", "issuer", "subject", "created_at"],
}


def upgrade():
    op.execute("""
    CREATE FUNCTION careertrack.current_owner() RETURNS uuid LANGUAGE sql STABLE
    SECURITY INVOKER SET search_path=pg_catalog AS $$
      SELECT CASE WHEN current_setting('app.user_id',true) ~*
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN NULLIF(current_setting('app.user_id',true)::uuid,
                    '00000000-0000-0000-0000-000000000000'::uuid) ELSE NULL END
    $$;
    REVOKE ALL ON FUNCTION careertrack.current_owner() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION careertrack.current_owner() TO ct_runtime,ct_importer;
    CREATE FUNCTION careertrack.immutable_identity() RETURNS trigger LANGUAGE plpgsql
    SECURITY INVOKER SET search_path=pg_catalog AS $$
    DECLARE field text;
    BEGIN
      FOREACH field IN ARRAY TG_ARGV LOOP
        IF (to_jsonb(NEW)->field) IS DISTINCT FROM (to_jsonb(OLD)->field) THEN
          RAISE EXCEPTION 'Identidade ou registro de criação imutável.' USING ERRCODE='23514';
        END IF;
      END LOOP;
      RETURN NEW;
    END $$;
    REVOKE ALL ON FUNCTION careertrack.immutable_identity() FROM PUBLIC;
    """)
    for table, column in TABLES.items():
        full = "careertrack." + table
        op.execute(f"ALTER TABLE {full} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {full} FORCE ROW LEVEL SECURITY")
        for command in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            roles = (
                "ct_runtime,ct_importer" if table in {"app_users", "applications"} else "ct_runtime"
            )
            condition = f"{column}=careertrack.current_owner()"
            if table != "app_users":
                condition += " AND EXISTS(SELECT 1 FROM careertrack.app_users p "
                condition += "WHERE p.id=careertrack.current_owner() AND p.state='active')"
            sql = f"CREATE POLICY owner_{command.lower()} ON {full} FOR {command} TO {roles}"
            if command in {"SELECT", "UPDATE", "DELETE"}:
                sql += f" USING ({condition})"
            if command in {"INSERT", "UPDATE"}:
                sql += f" WITH CHECK ({condition})"
            op.execute(sql)
        op.execute(
            f"CREATE POLICY offline_migration ON {full} TO ct_migrator USING(true) WITH CHECK(true)"
        )
        op.execute(
            f"CREATE POLICY offline_restore ON {full} TO ct_restore USING(true) WITH CHECK(true)"
        )
        op.execute(f"CREATE POLICY offline_backup ON {full} FOR SELECT TO ct_backup USING(true)")
        args = ",".join("'" + x + "'" for x in IMMUTABLE[table])
        op.execute(
            f"CREATE TRIGGER immutable_identity BEFORE UPDATE ON {full} FOR EACH ROW "
            f"EXECUTE FUNCTION careertrack.immutable_identity({args})"
        )
    op.execute(
        "CREATE POLICY privacy_pending_read ON careertrack.app_users FOR SELECT "
        "TO ct_privacy_admin USING(state='deletion_pending')"
    )
    op.execute(
        "CREATE POLICY privacy_pending_delete ON careertrack.app_users FOR DELETE "
        "TO ct_privacy_admin USING(state='deletion_pending')"
    )


def downgrade():
    for table in TABLES:
        full = "careertrack." + table
        op.execute(f"DROP TRIGGER immutable_identity ON {full}")
        if table == "app_users":
            for name in ("privacy_pending_read", "privacy_pending_delete"):
                op.execute(f"DROP POLICY {name} ON {full}")
        for name in [
            "owner_select",
            "owner_insert",
            "owner_update",
            "owner_delete",
            "offline_migration",
            "offline_restore",
            "offline_backup",
        ]:
            op.execute(f"DROP POLICY {name} ON {full}")
        op.execute(f"ALTER TABLE {full} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {full} DISABLE ROW LEVEL SECURITY")
    op.execute("DROP FUNCTION careertrack.immutable_identity()")
    op.execute("DROP FUNCTION careertrack.current_owner()")
