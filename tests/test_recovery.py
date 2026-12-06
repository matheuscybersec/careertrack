"""Real pg_dump/SQL restore in disposable PostgreSQL; exclusively synthetic source data."""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet
from test_rls import accounts as accounts
from test_rls import owner

from careertrack.models import Application, AppUser, DeletionRequest, UserPreference
from careertrack.privacy import PrivacyService
from careertrack.recovery import EncryptedRecovery, RecoveryDenied, counts, load_keys
from careertrack.security_models import ServerSession


@pytest.fixture
def snapshot(accounts, postgres, tmp_path):
    operation = EncryptedRecovery([Fernet.generate_key()])
    backup = tmp_path / "backup.ctbackup"
    ledger = tmp_path / "latest.ctledger"
    result = operation.backup(
        postgres.backup, postgres.binaries / "pg_dump", backup, confirm_synthetic=True
    )
    operation.export_ledger(postgres.backup, ledger, confirm_synthetic=True)
    return operation, backup, ledger, result


def test_bk01_encrypted_real_restore_fields_relationships_rls_roles(accounts, postgres, snapshot):
    operation, backup, ledger, report = snapshot
    assert report["sessions_included"] is False
    assert backup.stat().st_mode & 0o777 == 0o600
    content = backup.read_bytes()
    assert b"Empresa" not in content and b"INSERT" not in content and b"Sint" not in content
    payload = operation._read(backup, "careertrack-encrypted-data-v1")
    assert "careertrack_security" not in payload["sql"] and payload["sessions_included"] is False
    with postgres.restore_database() as target:
        result = operation.restore(
            target.restore, target.security, backup, ledger, confirm_synthetic=True
        )
        assert result["status"] == "restored" and not result["sessions_restored"]
        assert result["counts"] == report["counts"]
        with target.restore.connect() as c:
            row = (
                c.execute(
                    sa.select(Application.__table__).where(Application.id == accounts.apps[0])
                )
                .mappings()
                .one()
            )
            assert row["notes"] == "Sintético: 'ação'; 10%\nlinha"
            assert row["salary_min"] == Decimal("123.45") and row["salary_max"] == Decimal("456.78")
        with target.runtime.begin() as c:
            assert c.scalar(sa.select(sa.func.count()).select_from(Application)) == 0
            owner(c, accounts.a.user_id)
            assert c.execute(sa.select(Application.id)).scalars().all() == [accounts.apps[0]]
            assert c.scalar(sa.select(sa.func.count()).select_from(UserPreference)) == 1
        with target.runtime.begin() as c:
            owner(c, accounts.b.user_id)
            assert c.execute(sa.select(Application.id)).scalars().all() == [accounts.apps[1]]


@pytest.mark.parametrize(
    "kind",
    [
        "wrong-key",
        "corrupt-backup",
        "corrupt-ledger",
        "old-ledger",
        "expired",
        "schema",
        "bad-rls",
        "bad-grants",
        "bad-function",
        "bad-trigger",
        "wrong-session-target",
    ],
)
def test_bk02_invalid_artifacts_fail_before_target_write(
    accounts, postgres, snapshot, tmp_path, kind
):
    operation, backup, ledger, report = snapshot
    original = operation
    if kind == "wrong-key":
        operation = EncryptedRecovery([Fernet.generate_key()])
    if kind in {"corrupt-backup", "corrupt-ledger"}:
        artifact = backup if kind == "corrupt-backup" else ledger
        data = bytearray(artifact.read_bytes())
        data[len(data) // 2] ^= 1
        artifact.write_bytes(data)
    if kind in {"old-ledger", "expired", "schema"}:
        path = ledger if kind == "old-ledger" else backup
        name = (
            "careertrack-encrypted-ledger-v1"
            if kind == "old-ledger"
            else "careertrack-encrypted-data-v1"
        )
        payload = original._read(path, name)
        if kind == "old-ledger":
            payload["created"] -= 120
        if kind == "expired":
            payload["expires"] = 1
        if kind == "schema":
            payload["schema_revision"] = "unknown-revision"
        path.unlink()
        original._write(path, payload)
    with postgres.restore_database() as target:
        now = datetime.now(UTC)
        with target.security.begin() as c:
            c.execute(
                sa.insert(ServerSession).values(
                    sid_hash="a" * 64,
                    owner_id=uuid4(),
                    sealed="synthetic",
                    created_at=now,
                    last_seen_at=now,
                    absolute_expires_at=now + timedelta(hours=8),
                )
            )
        if kind == "bad-rls":
            with target.migrator.begin() as c:
                c.execute(
                    sa.text("ALTER TABLE careertrack.applications DISABLE ROW LEVEL SECURITY")
                )
        if kind == "bad-grants":
            with target.migrator.begin() as c:
                c.execute(sa.text("GRANT USAGE ON SCHEMA careertrack_security TO ct_runtime"))
        if kind == "bad-function":
            with target.migrator.begin() as c:
                c.execute(
                    sa.text(
                        "CREATE OR REPLACE FUNCTION careertrack.current_owner() RETURNS uuid "
                        "LANGUAGE sql STABLE AS 'SELECT NULL::uuid'"
                    )
                )
        if kind == "bad-trigger":
            with target.migrator.begin() as c:
                c.execute(sa.text("DROP TRIGGER immutable_identity ON careertrack.applications"))
        with pytest.raises(RecoveryDenied):
            operation.restore(
                target.restore,
                postgres.security if kind == "wrong-session-target" else target.security,
                backup,
                ledger,
                confirm_synthetic=True,
            )
        with target.restore.connect() as c:
            assert not any(counts(c).values())
        with target.security.connect() as c:
            assert c.scalar(sa.select(sa.func.count()).select_from(ServerSession)) == 1


def test_bk03_mid_restore_failure_rolls_back_data_keeps_sessions_invalid(
    accounts, postgres, snapshot, tmp_path
):
    operation, backup, ledger, _ = snapshot
    payload = operation._read(backup, "careertrack-encrypted-data-v1")
    payload["sql"] += (
        "\nINSERT INTO careertrack.user_preferences(owner_id,campaign_goal) VALUES ('"
        + str(uuid4())
        + "',0);"
    )
    broken = tmp_path / "logical-failure.ctbackup"
    operation._write(broken, payload)
    with postgres.restore_database() as target:
        now = datetime.now(UTC)
        with target.security.begin() as c:
            c.execute(
                sa.insert(ServerSession).values(
                    sid_hash="b" * 64,
                    owner_id=accounts.a.user_id,
                    sealed="synthetic",
                    created_at=now,
                    last_seen_at=now,
                    absolute_expires_at=now + timedelta(hours=8),
                )
            )
        with pytest.raises(RecoveryDenied, match="rolled_back"):
            operation.restore(
                target.restore, target.security, broken, ledger, confirm_synthetic=True
            )
        with target.restore.connect() as c:
            assert not any(counts(c).values())
        with target.security.connect() as c:
            assert c.scalar(sa.select(sa.func.count()).select_from(ServerSession)) == 0


def test_bk04_latest_ledger_prevents_resurrecting_deleted_account(
    accounts, postgres, snapshot, tmp_path
):
    operation, backup, old_ledger, _ = snapshot

    # Synthetic-only lifecycle operation after the backup snapshot.
    class Sessions:
        def revoke_owner(self, context):
            pass

    PrivacyService(accounts.authorization, Sessions()).request_account_deletion(accounts.a)
    newest = tmp_path / "newest.ctledger"
    operation.export_ledger(postgres.backup, newest, confirm_synthetic=True)
    with postgres.restore_database() as target:
        result = operation.restore(
            target.restore, target.security, backup, newest, confirm_synthetic=True
        )
        assert result["deletion_requests_reapplied"] == 1
        with target.restore.connect() as c:
            assert (
                c.scalar(sa.select(AppUser.state).where(AppUser.id == accounts.a.user_id))
                == "deletion_pending"
            )
            assert (
                c.scalar(
                    sa.select(sa.func.count())
                    .select_from(Application)
                    .where(Application.owner_id == accounts.a.user_id)
                )
                == 0
            )
        with target.runtime.begin() as c:
            owner(c, accounts.a.user_id)
            assert c.scalar(sa.select(sa.func.count()).select_from(Application)) == 0
            assert c.scalar(sa.select(DeletionRequest.state)) == "pending"
        with target.runtime.begin() as c:
            owner(c, accounts.b.user_id)
            assert c.scalar(sa.select(sa.func.count()).select_from(Application)) == 1


def test_bk05_key_rotation_and_private_key_file(accounts, postgres, snapshot, tmp_path):
    operation, backup, ledger, _ = snapshot
    old = Fernet.generate_key()
    new = Fernet.generate_key()
    keys = tmp_path / "backup-key"
    keys.write_bytes(new + b"," + old)
    keys.chmod(0o600)
    assert load_keys(keys) == [new, old]
    keys.chmod(0o644)
    with pytest.raises(RecoveryDenied):
        load_keys(keys)
    payload = operation._read(backup, "careertrack-encrypted-data-v1")
    original = EncryptedRecovery([old])
    rotating = EncryptedRecovery([new, old])
    old_file = tmp_path / "old.ctbackup"
    original._write(old_file, payload)
    assert rotating._read(old_file, "careertrack-encrypted-data-v1")["counts"] == payload["counts"]
    new_file = tmp_path / "new.ctbackup"
    rotating._write(new_file, payload)
    with pytest.raises(RecoveryDenied):
        original._read(new_file, "careertrack-encrypted-data-v1")


def test_bk06_rejects_remote_personal_and_homologation_database_without_connecting(tmp_path):
    operation = EncryptedRecovery([Fernet.generate_key()])
    for url in [
        "postgresql+psycopg://ct_backup@remote.invalid/careertrack_test",
        "postgresql+psycopg://ct_backup/careertrack_auth_local?host=/tmp/not-used",
    ]:
        engine = sa.create_engine(url)
        try:
            with pytest.raises(RecoveryDenied, match="synthetic_local"):
                operation.backup(
                    engine, Path("/not-used"), tmp_path / "no.ctbackup", confirm_synthetic=True
                )
        finally:
            engine.dispose()
    assert not (tmp_path / "no.ctbackup").exists()


def test_bk07_cli_rejection_is_sanitized(accounts, postgres, tmp_path):
    key = tmp_path / "keys"
    key.write_bytes(Fernet.generate_key())
    key.chmod(0o600)
    environment = os.environ.copy()
    environment.update(
        CAREERTRACK_BACKUP_KEY_FILE=str(key), CAREERTRACK_BACKUP_DATABASE_URL=postgres.runtime_url
    )
    result = subprocess.run(
        [
            sys.executable,
            "scripts/encrypted_recovery.py",
            "backup",
            "--artifact",
            str(tmp_path / "no.ctbackup"),
            "--confirm-synthetic",
        ],
        env=environment,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert json.loads(result.stdout)["code"] == "restricted_operation_role_required"
    assert str(key) not in result.stdout and "postgresql" not in result.stdout
