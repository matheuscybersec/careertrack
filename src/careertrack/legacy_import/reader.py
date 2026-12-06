"""Read-only, bounded and schema-checked source access."""

import hashlib
import sqlite3
from contextlib import contextmanager
from pathlib import Path

FIELD_MAP = {
    "id": "legacy_id",
    "empresa": "company",
    "vaga": "role",
    "nivel": "level",
    "area": "professional_area",
    "data_candidatura": "application_date",
    "plataforma": "platform",
    "classificacao": "classification",
    "status": "status",
    "contato_realizado": "contact_made",
    "link_vaga": "vacancy_url",
    "observacoes": "notes",
    "created_at": "created_at",
    "updated_at": "updated_at",
    "teve_resposta": "had_response",
    "teve_teste": "had_test",
    "teve_rh": "had_hr",
    "teve_tecnica": "had_technical",
    "teve_final": "had_final",
    "teve_oferta": "had_offer",
}
BOOL_FIELDS = {
    "contato_realizado",
    "teve_resposta",
    "teve_teste",
    "teve_rh",
    "teve_tecnica",
    "teve_final",
    "teve_oferta",
}


class ImportProblem(ValueError):
    """Only constant codes are allowed in external diagnostics."""


def source_hash(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_source(path):
    path = Path(path).resolve(strict=True)
    # This release is explicitly synthetic-only. No personal jobs.db, even if passed accidentally.
    if path.name == "jobs.db":
        raise ImportProblem("personal_database_forbidden")
    if not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
        raise ImportProblem("source_unavailable_or_too_large")
    if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal")):
        raise ImportProblem("source_not_quiescent")
    return path


@contextmanager
def open_source(path):
    path = check_source(path)
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        connection.enable_load_extension(False)
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        yield connection
    finally:
        connection.close()


def read_rows(connection):
    table = connection.execute(
        "SELECT type, sql FROM sqlite_master WHERE name='applications'"
    ).fetchone()
    if (
        not table
        or table["type"] != "table"
        or not isinstance(table["sql"], str)
        or "VIRTUAL" in table["sql"].upper()
    ):
        raise ImportProblem("incompatible_schema")
    columns = connection.execute("PRAGMA table_xinfo(applications)").fetchall()
    if {row["name"] for row in columns} != set(FIELD_MAP) or len(columns) != 20:
        raise ImportProblem("incompatible_schema")
    if any(
        column["hidden"] != 0 or (column["name"] != "id" and column["pk"] != 0)
        for column in columns
    ):
        raise ImportProblem("incompatible_schema")
    for column in columns:
        expected = "INTEGER" if column["name"] in BOOL_FIELDS | {"id"} else "TEXT"
        if column["type"].upper() != expected or (column["name"] == "id" and column["pk"] != 1):
            raise ImportProblem("incompatible_schema")
    if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise ImportProblem("source_integrity_failed")
    rows = connection.execute("SELECT * FROM applications ORDER BY id LIMIT 100001").fetchall()
    if len(rows) > 100000:
        raise ImportProblem("too_many_rows")
    return rows
