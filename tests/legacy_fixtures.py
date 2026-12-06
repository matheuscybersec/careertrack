"""Synthetic reproduction of the 20-column legacy SQLite schema. No personal source access."""

import sqlite3

LEGACY_SCHEMA = """
CREATE TABLE applications (
id INTEGER PRIMARY KEY AUTOINCREMENT,
empresa TEXT NOT NULL CHECK(TRIM(empresa) <> ''),
vaga TEXT NOT NULL CHECK(TRIM(vaga) <> ''),
nivel TEXT NOT NULL, area TEXT NOT NULL, data_candidatura TEXT NOT NULL,
plataforma TEXT NOT NULL,
classificacao TEXT NOT NULL CHECK(classificacao IN ('A','B','C')),
status TEXT NOT NULL,
contato_realizado INTEGER NOT NULL DEFAULT 0 CHECK(contato_realizado IN (0,1)),
link_vaga TEXT, observacoes TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
teve_resposta INTEGER NOT NULL DEFAULT 0 CHECK(teve_resposta IN (0,1)),
teve_teste INTEGER NOT NULL DEFAULT 0 CHECK(teve_teste IN (0,1)),
teve_rh INTEGER NOT NULL DEFAULT 0 CHECK(teve_rh IN (0,1)),
teve_tecnica INTEGER NOT NULL DEFAULT 0 CHECK(teve_tecnica IN (0,1)),
teve_final INTEGER NOT NULL DEFAULT 0 CHECK(teve_final IN (0,1)),
teve_oferta INTEGER NOT NULL DEFAULT 0 CHECK(teve_oferta IN (0,1)))
"""


def row(**changes):
    return (
        dict(
            id=1,
            empresa="Empresa Demonstração Ágil 漢字",
            vaga="Analista Demo",
            nivel="Júnior",
            area="SOC",
            data_candidatura="2026-01-01",
            plataforma="LinkedIn",
            classificacao="A",
            status="Contratado",
            contato_realizado=0,
            link_vaga="https://example.invalid/vaga",
            observacoes="ação 🛡️, teste\nlinha",
            created_at="2026-01-01T10:30:45.123456-03:00",
            updated_at="2026-02-01T10:30:45.654321-03:00",
            teve_resposta=0,
            teve_teste=1,
            teve_rh=0,
            teve_tecnica=1,
            teve_final=0,
            teve_oferta=0,
        )
        | changes
    )


def write_source(path, rows):
    with sqlite3.connect(path) as c:
        c.execute(LEGACY_SCHEMA)
        # Corrupt-data fixtures deliberately bypass only CHECK, never affect production databases.
        c.execute("PRAGMA ignore_check_constraints=ON")
        for item in rows:
            c.execute(
                "INSERT INTO applications ("
                + ",".join(item)
                + ") VALUES ("
                + ",".join("?" for _ in item)
                + ")",
                list(item.values()),
            )
    return path
