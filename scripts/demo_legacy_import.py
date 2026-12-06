"""Developer-only synthetic demo; requires the test extras and repository root as cwd."""


def main():
    import json
    import sqlite3
    import sys
    import tempfile
    from pathlib import Path
    from uuid import UUID

    sys.path[:0] = [str(Path("src").resolve()), str(Path("tests").resolve())]
    import sqlalchemy as sa
    from conftest import postgres, set_owner
    from legacy_fixtures import row, write_source
    from sqlalchemy.orm import Session

    from careertrack.legacy_import.service import run_import
    from careertrack.models import Application, AppUser

    server = postgres.__wrapped__()
    pg = next(server)
    try:
        with tempfile.TemporaryDirectory(prefix="careertrack-f02b-demo-") as temp:
            path = Path(temp) / "synthetic.sqlite"
            write_source(path, [row(id=1), row(id=2), row(id=3)])
            owner = UUID("00000000-0000-4000-8000-000000000111")
            sid = UUID("00000000-0000-4000-8000-000000000777")
            with Session(pg.runtime) as s:
                set_owner(s, owner)
                s.add(AppUser(id=owner))
                s.commit()
            reports = []
            for name, apply in [("preview", False), ("initial", True), ("repeat", True)]:
                reports.append(
                    {
                        "scenario": name,
                        "report": run_import(
                            pg.importer, source=path, owner_id=owner, source_id=sid, commit=apply
                        ),
                    }
                )
            with sqlite3.connect(path) as c:
                data = row(id=4)
                c.execute(
                    "INSERT INTO applications ("
                    + ",".join(data)
                    + ") VALUES ("
                    + ",".join(("?" for _ in data))
                    + ")",
                    list(data.values()),
                )
            reports.append(
                {
                    "scenario": "increment",
                    "report": run_import(
                        pg.importer, source=path, owner_id=owner, source_id=sid, commit=True
                    ),
                }
            )
            with sqlite3.connect(path) as c:
                c.execute("UPDATE applications SET vaga='Alteração sintética' WHERE id=1")
            reports.append(
                {
                    "scenario": "source_conflict",
                    "report": run_import(
                        pg.importer, source=path, owner_id=owner, source_id=sid, commit=True
                    ),
                }
            )
            with sqlite3.connect(path) as c:
                c.execute("UPDATE applications SET vaga='Analista Demo' WHERE id=1")
            with Session(pg.runtime) as s:
                target = s.scalar(sa.select(Application).where(Application.legacy_id == 2))
                target.next_action = "Alteração sintética"
                s.commit()
            reports.append(
                {
                    "scenario": "destination_conflict",
                    "report": run_import(
                        pg.importer, source=path, owner_id=owner, source_id=sid, commit=True
                    ),
                }
            )
            with pg.backup.connect() as c:
                count = c.execute(
                    sa.text("SELECT count(*) FROM careertrack.applications")
                ).scalar_one()
                orphan = c.execute(
                    sa.text(
                        "SELECT count(*) FROM careertrack.applications a LEFT JOIN "
                        "careertrack.app_users u ON a.owner_id=u.id WHERE u.id IS NULL"
                    )
                ).scalar_one()
                version = c.execute(sa.text("SHOW server_version")).scalar_one()
            assert count == 4 and orphan == 0
            assert reports[0]["report"]["imported"] == 0
            assert reports[1]["report"]["imported"] == 3
            assert reports[2]["report"]["identical"] == 3
            assert reports[3]["report"]["imported"] == 1
            assert all((x["report"]["status"] == "rejected" for x in reports[4:]))
            output = Path(".test-artifacts/import-demo.json")
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(
                json.dumps(
                    {
                        "data": "synthetic only",
                        "reports": reports,
                        "target_rows_final": count,
                        "orphan_rows": orphan,
                        "postgresql": version,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            print(
                "Synthetic preview/apply/repeat/increment/conflicts: verified; final rows=4,"
                " orphan rows=0."
            )
    finally:
        try:
            next(server)
        except StopIteration:
            pass


if __name__ == "__main__":
    main()
