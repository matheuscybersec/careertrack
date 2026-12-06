import json
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from conftest import set_owner
from legacy_fixtures import row, write_source
from sqlalchemy.orm import Session

from careertrack.legacy_import.cli import main
from careertrack.legacy_import.reader import ImportProblem, open_source, source_hash
from careertrack.legacy_import.service import run_import
from careertrack.legacy_import.validation import NEW_NULL_FIELDS
from careertrack.models import Application, ApplicationEvent, AppUser


@pytest.fixture
def setup_import(session, postgres, tmp_path):
    owner = uuid4()
    set_owner(session, owner)
    session.add(AppUser(id=owner))
    session.commit()
    source = tmp_path / "legacy-synthetic.sqlite"
    stable_id = uuid4()

    def execute(*, commit=True, path=source, owner_id=owner, **changes):
        return run_import(
            postgres.importer,
            source=path,
            owner_id=owner_id,
            source_id=stable_id,
            commit=commit,
            **changes,
        )

    return source, owner, stable_id, execute


def count(engine, owner):
    with Session(engine) as session:
        set_owner(session, owner)
        return session.scalar(
            sa.select(sa.func.count()).select_from(Application).where(Application.owner_id == owner)
        )


def test_b01_empty_source(setup_import, postgres):
    source, owner, stable, execute = setup_import
    write_source(source, [])
    report = execute()
    assert report["status"] == "committed" and report["source_rows"] == 0
    assert report["source_sha256_before"] == report["source_sha256_after"]
    assert count(postgres.runtime, owner) == 0


def test_b02_preserve_all_twenty_fields(setup_import, postgres):
    source, owner, stable, execute = setup_import
    original = row()
    write_source(source, [original])
    before = source_hash(source)
    report = execute()
    assert report["status"] == "committed" and report["imported"] == 1
    assert report["target_rows_before"] == 0 and report["target_rows_after"] == 1
    assert report["warnings"][0]["code"] == "nonlinear_milestones_preserved"
    with Session(postgres.runtime) as s:
        saved = s.scalar(sa.select(Application).where(Application.owner_id == owner))
        # Independent specification, not the importer's conversion or mapping as an oracle.
        expected = {
            "legacy_id": 1,
            "company": original["empresa"],
            "role": original["vaga"],
            "level": "Júnior",
            "professional_area": "SOC",
            "application_date": date(2026, 1, 1),
            "platform": "LinkedIn",
            "classification": "A",
            "status": "Contratado",
            "contact_made": False,
            "vacancy_url": original["link_vaga"],
            "notes": original["observacoes"],
            "created_at": datetime(2026, 1, 1, 13, 30, 45, 123456, tzinfo=UTC),
            "updated_at": datetime(2026, 2, 1, 13, 30, 45, 654321, tzinfo=UTC),
            "had_response": False,
            "had_test": True,
            "had_hr": False,
            "had_technical": True,
            "had_final": False,
            "had_offer": False,
        }
        assert len(expected) == 20
        for field, value in expected.items():
            assert getattr(saved, field) == value, field
        assert isinstance(saved.id, UUID) and saved.id != UUID(int=1)
        assert saved.owner_id == owner and saved.legacy_id == 1
        assert saved.legacy_source == "sqlite:" + str(stable)
        assert all(getattr(saved, f) is None for f in NEW_NULL_FIELDS)
        assert saved.version == 1 and saved.had_offer is False and saved.contact_made is False
        assert saved.created_at == datetime.fromisoformat(original["created_at"]).astimezone(UTC)
        assert s.scalar(sa.select(sa.func.count()).select_from(ApplicationEvent)) == 0
    assert source_hash(source) == before


def test_b03_multiple_duplicates_and_booleans(setup_import, postgres):
    source, owner, stable, execute = setup_import
    write_source(
        source, [row(id=1, contato_realizado=0), row(id=2, contato_realizado=1), row(id=3)]
    )
    report = execute()
    assert report["imported"] == 3
    with Session(postgres.runtime) as s:
        saved = s.scalars(sa.select(Application).order_by(Application.legacy_id)).all()
        assert [x.contact_made for x in saved] == [False, True, False]
        assert len({x.id for x in saved}) == 3
        assert len({x.company for x in saved}) == 1


def test_b04_read_only_connection_and_hash(tmp_path):
    source = write_source(tmp_path / "readonly.sqlite", [row()])
    before = source_hash(source)
    with open_source(source) as connection:
        assert connection.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("DELETE FROM applications")
    assert source_hash(source) == before


def test_b05_missing_owner(setup_import, postgres):
    source, owner, stable, execute = setup_import
    write_source(source, [row()])
    report = execute(owner_id=uuid4())
    assert report["status"] == "rejected" and report["imported"] == 0
    assert report["problems"] == [{"code": "owner_missing_or_inactive"}]
    assert count(postgres.runtime, owner) == 0


def test_b06_owner_scope(setup_import, postgres, session):
    source, owner, stable, execute = setup_import
    write_source(source, [row()])
    other = uuid4()
    set_owner(session, other)
    session.add(AppUser(id=other))
    session.commit()
    assert execute()["imported"] == 1
    assert execute(owner_id=other)["imported"] == 1
    assert count(postgres.runtime, owner) == count(postgres.runtime, other) == 1
    assert execute()["identical"] == 1


@pytest.mark.parametrize(
    "schema",
    [
        "CREATE TABLE applications(id INTEGER PRIMARY KEY, empresa TEXT)",
        "CREATE VIEW applications AS SELECT 1 AS id",
        "CREATE TABLE applications(id TEXT PRIMARY KEY)",
    ],
)
def test_b07_incompatible_schema(setup_import, schema):
    source, _, _, execute = setup_import
    with sqlite3.connect(source) as c:
        c.execute(schema)
    report = execute()
    assert report["status"] == "rejected" and report["problems"][0]["code"] == "incompatible_schema"


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("empresa", " ", "invalid_company"),
        ("vaga", "", "invalid_role"),
        ("data_candidatura", "2026-02-30", "invalid_application_date"),
        ("data_candidatura", "2999-01-01", "future_application_date"),
        ("link_vaga", "javascript:alert(1)", "invalid_url"),
        ("link_vaga", "https://name:password@example.invalid", "invalid_url"),
        ("empresa", "x" * 201, "invalid_company"),
        ("observacoes", "x" * 5001, "invalid_notes"),
        ("status", "Unknown", "invalid_status"),
        ("nivel", "Unknown", "invalid_level"),
        ("contato_realizado", 2, "invalid_boolean"),
        ("teve_rh", "yes", "invalid_boolean"),
        ("created_at", "", "timestamp_missing"),
        ("updated_at", "2026-01-01T10:00:00", "timestamp_timezone_required"),
        ("created_at", "2026-01-01", "timestamp_invalid"),
        ("created_at", "2026-01-01T10:00:00.1234567Z", "timestamp_precision"),
        ("updated_at", "2020-01-01T00:00:00Z", "timestamp_order"),
    ],
)
def test_b08_invalid_atomic(setup_import, postgres, field, value, code):
    source, owner, _, execute = setup_import
    write_source(source, [row(id=1), row(id=2, **{field: value})])
    before = source_hash(source)
    report = execute()
    assert report["status"] == "rejected" and report["invalid"] == 1 and report["imported"] == 0
    assert code in {p["code"] for p in report["problems"]}
    assert count(postgres.runtime, owner) == 0 and source_hash(source) == before


def test_b09_explicit_timezone_no_guess(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row(created_at="2026-01-01T10:00:00")])
    assert execute()["status"] == "rejected"
    assert execute(legacy_timezone="America/Sao_Paulo")["imported"] == 1
    with Session(postgres.runtime) as s:
        saved = s.scalar(sa.select(Application))
        assert saved.created_at.hour == 13


@pytest.mark.parametrize(
    "stamp,zone",
    [("2026-11-01T01:30:00", "America/New_York"), ("2026-03-08T02:30:00", "America/New_York")],
)
def test_b10_ambiguous_or_nonexistent_local_time(setup_import, stamp, zone):
    source, _, _, execute = setup_import
    write_source(source, [row(created_at=stamp)])
    assert execute(legacy_timezone=zone)["status"] == "rejected"


def test_b11_idempotence_and_increment(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row()])
    first = execute()
    assert first["imported"] == 1
    assert execute()["identical"] == 1
    with sqlite3.connect(source) as c:
        r = row(id=2)
        c.execute(
            "INSERT INTO applications ("
            + ",".join(r)
            + ") VALUES ("
            + ",".join("?" for _ in r)
            + ")",
            list(r.values()),
        )
    second = execute()
    assert second["imported"] == 1 and second["identical"] == 1
    assert second["source_sha256_before"] != first["source_sha256_before"]
    assert count(postgres.runtime, owner) == 2


def test_b12_source_conflict_does_not_overwrite(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row()])
    execute()
    with sqlite3.connect(source) as c:
        c.execute("UPDATE applications SET vaga='Changed source'")
    report = execute()
    assert report["conflicts"] == 1 and report["status"] == "rejected"
    with Session(postgres.runtime) as s:
        assert s.scalar(sa.select(Application)).role == "Analista Demo"


def test_b13_destination_conflict_and_atomic_new(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row()])
    execute()
    with Session(postgres.runtime) as s:
        saved = s.scalar(sa.select(Application))
        saved.next_action = "Edited later"
        s.commit()
    with sqlite3.connect(source) as c:
        r = row(id=2)
        c.execute(
            "INSERT INTO applications ("
            + ",".join(r)
            + ") VALUES ("
            + ",".join("?" for _ in r)
            + ")",
            list(r.values()),
        )
    report = execute()
    assert report["conflicts"] == 1 and report["imported"] == 0
    assert any(p["code"] == "destination_changed" for p in report["problems"])
    assert count(postgres.runtime, owner) == 1
    with Session(postgres.runtime) as s:
        assert s.scalar(sa.select(Application)).next_action == "Edited later"


def test_b14_removed_source_never_deletes_target(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row()])
    execute()
    with sqlite3.connect(source) as c:
        c.execute("DELETE FROM applications")
    assert execute()["status"] == "committed" and count(postgres.runtime, owner) == 1


def test_b15_dry_run_and_report_sanitized(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row(observacoes="PRIVATE-NOTES-SECRET")])
    before = source_hash(source)
    report = execute(commit=False)
    assert report["status"] == "preview" and report["new"] == 1 and report["imported"] == 0
    assert report["target_rows_before"] == report["target_rows_after"] == 0
    assert count(postgres.runtime, owner) == 0 and before == source_hash(source)
    serialized = json.dumps(report)
    assert "PRIVATE-NOTES-SECRET" not in serialized and str(source) not in serialized
    assert "Empresa Demonstração" not in serialized and str(owner) not in serialized


@pytest.mark.parametrize("exception_type", [RuntimeError, KeyboardInterrupt])
def test_b16_failure_interruption_rollback(setup_import, postgres, exception_type):
    source, owner, _, execute = setup_import
    write_source(source, [row(id=1), row(id=2)])
    calls = 0

    def interrupt(conn, cursor, statement, parameters, context, executemany):
        nonlocal calls
        if statement.startswith("INSERT INTO careertrack.applications"):
            calls += 1
            if calls == 2:
                raise exception_type("synthetic interruption")

    sa.event.listen(postgres.importer, "before_cursor_execute", interrupt)
    try:
        with pytest.raises(exception_type):
            execute()
    finally:
        sa.event.remove(postgres.importer, "before_cursor_execute", interrupt)
    assert count(postgres.runtime, owner) == 0
    assert execute()["imported"] == 2


def test_b17_source_modified_during_apply_rolls_back(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row()])

    def mutate(conn, cursor, statement, parameters, context, executemany):
        if statement.startswith("INSERT INTO careertrack.applications"):
            # Do not write through the importer connection; emulate unrelated mutation of a copy.
            with source.open("ab") as f:
                f.write(b"changed")

    sa.event.listen(postgres.importer, "after_cursor_execute", mutate)
    try:
        report = execute()
    finally:
        sa.event.remove(postgres.importer, "after_cursor_execute", mutate)
    assert report["status"] == "rejected" and report["imported"] == 0
    assert any(p["code"] == "source_changed" for p in report["problems"])
    assert count(postgres.runtime, owner) == 0


def test_b18_concurrent_reexecution(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row()])
    with ThreadPoolExecutor(max_workers=2) as pool:
        reports = list(pool.map(lambda _: execute(), range(2)))
    assert all(r["status"] == "committed" for r in reports)
    assert sum(r["imported"] for r in reports) == 1 and count(postgres.runtime, owner) == 1


def test_b19_synthetic_backup_restore(setup_import, postgres, tmp_path):
    source, owner, _, execute = setup_import
    write_source(source, [row()])
    backup_dir = tmp_path / "private-backups"
    backup_dir.mkdir(mode=0o700)
    backup = backup_dir / "source-copy.sqlite"
    shutil.copyfile(source, backup)
    backup.chmod(0o600)
    digest = source_hash(source)
    with sqlite3.connect(source) as c:
        c.execute("DELETE FROM applications")
    restored = tmp_path / "restored-synthetic.sqlite"
    shutil.copyfile(backup, restored)
    assert source_hash(restored) == digest
    with open_source(restored) as c:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert execute(path=restored)["imported"] == 1 and count(postgres.runtime, owner) == 1
    assert backup.stat().st_mode & 0o777 == 0o600


def test_b20_cli_preview_apply_and_errors(setup_import, postgres, monkeypatch, capsys):
    source, owner, stable, _ = setup_import
    write_source(source, [row()])
    monkeypatch.setenv("CAREERTRACK_IMPORT_DATABASE_URL", postgres.importer_url)
    args = [
        "--source",
        str(source),
        "--owner",
        str(owner),
        "--source-id",
        str(stable),
        "--confirm-synthetic",
    ]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "preview"
    assert main(args + ["--apply"]) == 0
    assert json.loads(capsys.readouterr().out)["imported"] == 1
    monkeypatch.setenv(
        "CAREERTRACK_IMPORT_DATABASE_URL", "postgresql+psycopg://secret:TOPSECRET@remote.invalid/db"
    )
    assert main(args) == 2
    assert "TOPSECRET" not in capsys.readouterr().out


def test_b21_personal_name_blocked_before_open(tmp_path):
    personal = tmp_path / "jobs.db"
    personal.write_bytes(b"not opened")
    with pytest.raises(ImportProblem, match="personal_database_forbidden"):
        with open_source(personal):
            pass


def test_b22_untracked_legacy_destination_conflict(setup_import, postgres, session):
    source, owner, stable, execute = setup_import
    write_source(source, [row()])
    session.add(
        Application(
            owner_id=owner,
            company="Earlier",
            role="Earlier",
            application_date=date(2026, 1, 1),
            legacy_id=1,
            legacy_source="sqlite:" + str(stable),
        )
    )
    session.commit()
    assert execute()["conflicts"] == 1 and count(postgres.runtime, owner) == 1


def test_b23_offer_does_not_infer_milestones(setup_import, postgres):
    source, owner, _, execute = setup_import
    write_source(source, [row(status="Oferta", teve_resposta=0, teve_teste=0, teve_tecnica=0)])
    assert execute()["imported"] == 1
    with Session(postgres.runtime) as session:
        saved = session.scalar(sa.select(Application))
        assert saved.status == "Oferta" and not saved.had_offer and not saved.had_response


def test_b24_missing_timestamp_null(setup_import, postgres):
    from legacy_fixtures import LEGACY_SCHEMA

    source, owner, _, execute = setup_import
    item = row(created_at=None)
    with sqlite3.connect(source) as c:
        c.execute(LEGACY_SCHEMA.replace("created_at TEXT NOT NULL", "created_at TEXT"))
        c.execute(
            "INSERT INTO applications ("
            + ",".join(item)
            + ") VALUES ("
            + ",".join("?" for _ in item)
            + ")",
            list(item.values()),
        )
    report = execute()
    assert any(p["code"] == "timestamp_missing" for p in report["problems"])
    assert count(postgres.runtime, owner) == 0


def test_b25_wal_and_invalid_sqlite_rejected(setup_import):
    source, _, _, execute = setup_import
    write_source(source, [row()])
    sidecar = source.with_name(source.name + "-wal")
    sidecar.write_bytes(b"synthetic")
    assert execute()["problems"][0]["code"] == "source_not_quiescent"
    sidecar.unlink()
    source.write_bytes(b"not a sqlite database")
    report = execute()
    assert report["status"] == "rejected"
    assert "not a sqlite" not in json.dumps(report)


def test_b26_renamed_source_identity_stays_stable(setup_import, tmp_path):
    source, _, _, execute = setup_import
    write_source(source, [row()])
    execute()
    renamed = tmp_path / "renamed source 漢字.sqlite"
    shutil.copyfile(source, renamed)
    assert execute(path=renamed)["identical"] == 1


def test_b27_inactive_owner_and_privileged_import_rejected(setup_import, postgres, session):
    source, owner, stable, execute = setup_import
    write_source(source, [row()])
    privileged = run_import(
        postgres.migrator, source=source, owner_id=owner, source_id=stable, commit=True
    )
    assert privileged["problems"][0]["code"] == "unsafe_import_role"
    profile = session.get(AppUser, owner)
    profile.state = "deletion_pending"
    session.commit()
    assert execute()["problems"][0]["code"] == "owner_missing_or_inactive"


def test_b28_cli_interruption_is_not_false_success(setup_import, monkeypatch, capsys):
    from careertrack.legacy_import import cli

    source, owner, stable, _ = setup_import
    monkeypatch.setenv(
        "CAREERTRACK_IMPORT_DATABASE_URL", "postgresql+psycopg://ct_runtime@localhost/synthetic"
    )

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_import", interrupt)
    assert (
        main(
            [
                "--source",
                str(source),
                "--owner",
                str(owner),
                "--source-id",
                str(stable),
                "--confirm-synthetic",
                "--apply",
            ]
        )
        == 130
    )
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "interrupted" and report["imported"] is None


def test_b29_cli_real_subprocess(setup_import, postgres):
    import os
    import subprocess
    import sys

    from conftest import ROOT

    source, owner, stable, _ = setup_import
    write_source(source, [row()])
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src")
    environment["CAREERTRACK_IMPORT_DATABASE_URL"] = postgres.importer_url
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "careertrack.legacy_import.cli",
            "--source",
            str(source),
            "--owner",
            str(owner),
            "--source-id",
            str(stable),
            "--confirm-synthetic",
            "--apply",
        ],
        env=environment,
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["status"] == "committed" and report["imported"] == 1
    assert count(postgres.runtime, owner) == 1


@pytest.mark.parametrize(
    "old,new",
    [
        ("contato_realizado", "contact_made"),
        ("teve_resposta", "had_response"),
        ("teve_teste", "had_test"),
        ("teve_rh", "had_hr"),
        ("teve_tecnica", "had_technical"),
        ("teve_final", "had_final"),
        ("teve_oferta", "had_offer"),
    ],
)
def test_b30_each_boolean_independently_preserved(setup_import, postgres, old, new):
    source, _, _, execute = setup_import
    values = {
        key: 0
        for key in [
            "contato_realizado",
            "teve_resposta",
            "teve_teste",
            "teve_rh",
            "teve_tecnica",
            "teve_final",
            "teve_oferta",
        ]
    }
    values[old] = 1
    write_source(source, [row(**values)])
    assert execute()["imported"] == 1
    with Session(postgres.runtime) as s:
        saved = s.scalar(sa.select(Application))
        for field in [
            "contact_made",
            "had_response",
            "had_test",
            "had_hr",
            "had_technical",
            "had_final",
            "had_offer",
        ]:
            assert getattr(saved, field) is (field == new)


@pytest.mark.parametrize("extra", ["generated", "composite_pk"])
def test_b31_hidden_columns_and_composite_key_rejected(setup_import, extra):
    from legacy_fixtures import LEGACY_SCHEMA

    source, _, _, execute = setup_import
    schema = LEGACY_SCHEMA
    if extra == "generated":
        schema = schema[:-2] + ", generated_extra TEXT GENERATED ALWAYS AS (empresa) VIRTUAL)"
    else:
        schema = schema.replace("id INTEGER PRIMARY KEY AUTOINCREMENT", "id INTEGER")
        schema = schema[:-2] + ", PRIMARY KEY(id,empresa))"
    with sqlite3.connect(source) as c:
        c.execute(schema)
    assert execute()["problems"][0]["code"] == "incompatible_schema"
