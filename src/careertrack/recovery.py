"""Bounded, authenticated encrypted PostgreSQL backup/restore; synthetic LOCAL scope only."""

import json
import os
import selectors
import stat
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import sqlalchemy as sa
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy.dialects.postgresql import insert

from .models import Application, AppUser, DeletionRequest, UserPreference
from .roles import DOMAIN_TABLES

REVISION = "0006_privacy_ledger"
MAX_SQL = 16 * 1024 * 1024
MAX_ENVELOPE = 2 * MAX_SQL + 1024 * 1024
MAX_CIPHER = 2 * MAX_ENVELOPE


class RecoveryDenied(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def local_synthetic(engine, role):
    url = engine.url
    socket = url.query.get("host", "")
    if (
        url.drivername != "postgresql+psycopg"
        or url.host is not None
        or not socket.startswith("/")
        or "," in socket
        or url.password
        or set(url.query) - {"host", "port"}
        or not (url.database or "").startswith(("careertrack_test", "careertrack_synthetic"))
    ):
        raise RecoveryDenied("synthetic_local_database_required")
    with engine.connect() as c:
        row = c.execute(
            sa.text(
                "SELECT current_user,r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,"
                "EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid), "
                "EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN "
                "('careertrack','careertrack_security') AND n.nspowner=r.oid), "
                "EXISTS(SELECT 1 FROM pg_tables t WHERE t.schemaname IN "
                "('careertrack','careertrack_security') AND t.tableowner=current_user) "
                "FROM pg_roles r WHERE r.rolname=current_user"
            )
        ).one()
        if row[0] != role or any(row[1:]):
            raise RecoveryDenied("restricted_operation_role_required")
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


def counts(connection):
    return {
        table: connection.scalar(sa.text(f"SELECT count(*) FROM careertrack.{table}"))
        for table in DOMAIN_TABLES
    }


def schema(connection):
    if connection.scalar(sa.text("SELECT version_num FROM public.alembic_version")) != REVISION:
        raise RecoveryDenied("schema_revision_mismatch")
    secure = connection.scalar(
        sa.text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n "
            "ON n.oid=c.relnamespace WHERE n.nspname='careertrack' AND c.relkind='r' "
            "AND c.relrowsecurity AND c.relforcerowsecurity"
        )
    )
    if secure != len(DOMAIN_TABLES):
        raise RecoveryDenied("rls_required")
    policies = connection.execute(
        sa.text(
            "SELECT tablename,policyname,roles,cmd,qual,with_check "
            "FROM pg_policies WHERE schemaname='careertrack' ORDER BY tablename,policyname"
        )
    ).all()
    role_rows = connection.execute(
        sa.text(
            "SELECT rolname,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb, "
            "EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) "
            "FROM pg_roles r WHERE rolname IN ('ct_runtime','ct_session','ct_importer',"
            "'ct_backup','ct_restore','ct_privacy_admin') ORDER BY rolname"
        )
    ).all()
    if len(role_rows) != 6 or any(any(row[1:]) for row in role_rows):
        raise RecoveryDenied("restricted_role_matrix_required")
    cross = connection.scalar(
        sa.text(
            "SELECT has_schema_privilege('ct_runtime','careertrack_security','USAGE') OR "
            "has_schema_privilege('ct_session','careertrack','USAGE') OR "
            "has_schema_privilege('ct_restore','careertrack','CREATE') OR "
            "has_table_privilege('ct_backup','careertrack.applications','INSERT') OR "
            "has_table_privilege('ct_importer','careertrack.applications','DELETE')"
        )
    )
    if cross:
        raise RecoveryDenied("role_grants_mismatch")
    functions = connection.execute(
        sa.text(
            "SELECT p.proname,pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='careertrack' "
            "AND p.proname IN ('current_owner','immutable_identity') ORDER BY p.proname"
        )
    ).all()
    acls = connection.execute(
        sa.text(
            "SELECT c.relname,c.relacl::text FROM pg_class c "
            "JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='careertrack' AND c.relkind='r' ORDER BY c.relname"
        )
    ).all()
    column_acls = connection.execute(
        sa.text(
            "SELECT c.relname,a.attname,a.attacl::text FROM pg_attribute a JOIN pg_class c "
            "ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='careertrack' AND a.attacl IS NOT NULL ORDER BY c.relname,a.attname"
        )
    ).all()
    columns = connection.execute(
        sa.text(
            "SELECT table_name,column_name,data_type,udt_name,is_nullable,column_default,"
            "character_maximum_length,numeric_precision,numeric_scale "
            "FROM information_schema.columns "
            "WHERE table_schema='careertrack' ORDER BY table_name,ordinal_position"
        )
    ).all()
    constraints = connection.execute(
        sa.text(
            "SELECT t.relname,c.conname,pg_get_constraintdef(c.oid) FROM pg_constraint c "
            "JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace "
            "WHERE n.nspname='careertrack' ORDER BY t.relname,c.conname"
        )
    ).all()
    triggers = connection.execute(
        sa.text(
            "SELECT c.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid) "
            "FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid "
            "JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='careertrack' AND NOT t.tgisinternal "
            "ORDER BY c.relname,t.tgname"
        )
    ).all()
    indexes = connection.execute(
        sa.text(
            "SELECT tablename,indexname,indexdef FROM pg_indexes "
            "WHERE schemaname='careertrack' ORDER BY tablename,indexname"
        )
    ).all()
    import hashlib

    return hashlib.sha256(
        json.dumps(
            {
                "policies": [tuple(row) for row in policies],
                "roles": [tuple(row) for row in role_rows],
                "functions": [tuple(row) for row in functions],
                "table_acls": [tuple(row) for row in acls],
                "column_acls": [tuple(row) for row in column_acls],
                "columns": [tuple(row) for row in columns],
                "constraints": [tuple(row) for row in constraints],
                "triggers": [tuple(row) for row in triggers],
                "indexes": [tuple(row) for row in indexes],
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()


def dump_bytes(command):
    # No plaintext file, bounded memory, bounded duration, no raw stderr in reports.
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "out")
    selector.register(process.stderr, selectors.EVENT_READ, "err")
    output = bytearray()
    warning = False
    deadline = time.monotonic() + 30
    try:
        while selector.get_map():
            if time.monotonic() > deadline:
                raise RecoveryDenied("dump_timeout")
            for key, _ in selector.select(timeout=1):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == "err":
                    warning = True
                else:
                    output.extend(chunk)
                    if len(output) > MAX_SQL:
                        raise RecoveryDenied("dump_size_limit")
        if process.wait(timeout=2) != 0:
            raise RecoveryDenied("dump_failed")
        return bytes(output), warning
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        selector.close()
        process.stdout.close()
        process.stderr.close()


class EncryptedRecovery:
    def __init__(self, keys):
        if not 1 <= len(keys) <= 3:
            raise RecoveryDenied("key_configuration_invalid")
        self.cipher = MultiFernet([Fernet(key) for key in keys])

    def _write(self, path, payload):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink() or stat.S_IMODE(path.parent.stat().st_mode) & 0o077:
            raise RecoveryDenied("private_artifact_directory_required")
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        if len(data) > MAX_ENVELOPE:
            raise RecoveryDenied("artifact_size_limit")
        encrypted = self.cipher.encrypt(data)
        descriptor = None
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            if descriptor is not None:
                path.unlink(missing_ok=True)
            raise RecoveryDenied("artifact_write_failed") from None

    def _read(self, path, kind):
        path = Path(path)
        if (
            path.is_symlink()
            or not path.is_file()
            or path.stat().st_size > MAX_CIPHER
            or stat.S_IMODE(path.stat().st_mode) & 0o077
        ):
            raise RecoveryDenied("private_artifact_required")
        try:
            data = self.cipher.decrypt(private_read(path, MAX_CIPHER))
            if len(data) > MAX_ENVELOPE:
                raise RecoveryDenied("artifact_size_limit")
            value = json.loads(data)
            if value["format"] != kind or value["schema_revision"] != REVISION:
                raise RecoveryDenied("artifact_format_or_schema_invalid")
            now = int(datetime.now(UTC).timestamp())
            if type(value["created"]) is not int or not value["created"] <= now + 60:
                raise RecoveryDenied("artifact_time_invalid")
            if value["expires"] <= now:
                raise RecoveryDenied("artifact_expired")
            return value
        except (InvalidToken, ValueError, TypeError, KeyError):
            raise RecoveryDenied("artifact_authentication_or_format_failed") from None

    def backup(self, source, pg_dump, path, *, confirm_synthetic=False):
        if confirm_synthetic is not True:
            raise RecoveryDenied("synthetic_confirmation_required")
        url = local_synthetic(source, "ct_backup")
        now = int(datetime.now(UTC).timestamp())
        with source.connect().execution_options(isolation_level="REPEATABLE READ") as c:
            with c.begin():
                c.exec_driver_sql("SET TRANSACTION READ ONLY")
                signature = schema(c)
                row_counts = counts(c)
                snapshot = c.scalar(sa.text("SELECT pg_export_snapshot()"))
                data, warning = dump_bytes(
                    [
                        str(pg_dump),
                        "--dbname=" + url,
                        "--data-only",
                        "--inserts",
                        "--column-inserts",
                        "--no-owner",
                        "--no-privileges",
                        "--no-comments",
                        "--enable-row-security",
                        "--schema=careertrack",
                        "--snapshot=" + snapshot,
                    ]
                )
        self._write(
            path,
            {
                "format": "careertrack-encrypted-data-v1",
                "schema_revision": REVISION,
                "created": now,
                "expires": now + 30 * 86400,
                "rls_signature": signature,
                "counts": row_counts,
                "sql": data.decode("utf-8"),
                "sessions_included": False,
            },
        )
        return {
            "status": "encrypted",
            "schema_revision": REVISION,
            "counts": row_counts,
            "sessions_included": False,
            "dump_warnings_present": warning,
        }

    def export_ledger(self, source, path, *, confirm_synthetic=False):
        if confirm_synthetic is not True:
            raise RecoveryDenied("synthetic_confirmation_required")
        local_synthetic(source, "ct_backup")
        now = int(datetime.now(UTC).timestamp())
        with source.connect() as c:
            schema(c)
            rows = c.execute(sa.select(DeletionRequest.__table__)).mappings().all()
        values = [
            {
                k: (
                    v.isoformat()
                    if isinstance(v, datetime)
                    else str(v)
                    if isinstance(v, UUID)
                    else v
                )
                for k, v in row.items()
            }
            for row in rows
        ]
        self._write(
            path,
            {
                "format": "careertrack-encrypted-ledger-v1",
                "schema_revision": REVISION,
                "created": now,
                "expires": now + 86400,
                "rows": values,
            },
        )
        return {"status": "encrypted_ledger", "records": len(values)}

    def restore(self, target, security, path, ledger_path, *, confirm_synthetic=False):
        if confirm_synthetic is not True:
            raise RecoveryDenied("synthetic_confirmation_required")
        target_fields = ("drivername", "host", "port", "database", "query")
        if any(
            getattr(target.url, field) != getattr(security.url, field) for field in target_fields
        ):
            raise RecoveryDenied("same_recovery_target_required")
        local_synthetic(target, "ct_restore")
        local_synthetic(security, "ct_session")
        backup = self._read(path, "careertrack-encrypted-data-v1")
        ledger = self._read(ledger_path, "careertrack-encrypted-ledger-v1")
        if ledger["created"] < backup["created"]:
            raise RecoveryDenied("newer_deletion_ledger_required")
        if not isinstance(backup["sql"], str) or len(backup["sql"].encode()) > MAX_SQL:
            raise RecoveryDenied("dump_size_limit")
        with target.connect() as c:
            if schema(c) != backup["rls_signature"]:
                raise RecoveryDenied("rls_schema_mismatch")
            if any(counts(c).values()):
                raise RecoveryDenied("empty_target_required")
        # Separate restricted capability, committed first; failure cannot restore sessions.
        with security.begin() as c:
            removed = c.execute(
                sa.text("DELETE FROM careertrack_security.server_sessions")
            ).rowcount
            c.execute(sa.text("DELETE FROM careertrack_security.login_transactions"))
        try:
            with target.begin() as c:
                c.exec_driver_sql(backup["sql"])
                if counts(c) != backup["counts"]:
                    raise RecoveryDenied("restored_counts_mismatch")
                for record in ledger["rows"]:
                    values = dict(record)
                    values["owner_id"] = UUID(values["owner_id"])
                    for key in ("requested_at", "confirmed_at"):
                        if values[key] is not None:
                            values[key] = datetime.fromisoformat(values[key])
                    query = insert(DeletionRequest).values(**values)
                    c.execute(
                        query.on_conflict_do_update(
                            index_elements=[DeletionRequest.owner_id],
                            set_={key: query.excluded[key] for key in values if key != "owner_id"},
                        )
                    )
                    owner = values["owner_id"]
                    c.execute(sa.delete(Application).where(Application.owner_id == owner))
                    c.execute(sa.delete(UserPreference).where(UserPreference.owner_id == owner))
                    if values["state"] == "external_confirmed":
                        c.execute(sa.delete(AppUser).where(AppUser.id == owner))
                    else:
                        c.execute(
                            sa.update(AppUser)
                            .where(AppUser.id == owner)
                            .values(state="deletion_pending", display_name=None)
                        )
                if schema(c) != backup["rls_signature"]:
                    raise RecoveryDenied("restored_rls_mismatch")
                final_counts = counts(c)
        except (sa.exc.SQLAlchemyError, KeyError, ValueError, TypeError):
            raise RecoveryDenied("restore_failed_rolled_back_sessions_stay_invalid") from None
        return {
            "status": "restored",
            "schema_revision": REVISION,
            "counts": final_counts,
            "deletion_requests_reapplied": len(ledger["rows"]),
            "target_sessions_removed": removed,
            "sessions_restored": False,
        }


def private_read(path, limit):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077
                or info.st_size > limit
            ):
                raise RecoveryDenied("private_file_required")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise RecoveryDenied("artifact_size_limit")
            return data
    except OSError:
        raise RecoveryDenied("private_file_required") from None


def load_keys(path):
    keys = private_read(path, 1024).strip().split(b",")
    if not 1 <= len(keys) <= 3:
        raise RecoveryDenied("key_configuration_invalid")
    for key in keys:
        Fernet(key)
    return keys
