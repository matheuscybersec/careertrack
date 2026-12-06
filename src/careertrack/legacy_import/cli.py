"""Synthetic-only administrative CLI. No web endpoint or credential arguments."""

import argparse
import json
import os

import sqlalchemy as sa

from .service import run_import


def main(argv=None):
    parser = argparse.ArgumentParser(description="Importação controlada de SQLite sintético")
    parser.add_argument("--source", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument(
        "--source-id", required=True, help="UUID estável; reutilizar para a mesma base"
    )
    parser.add_argument("--legacy-timezone")
    parser.add_argument("--confirm-synthetic", action="store_true", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    engine = None
    try:
        url = sa.engine.make_url(os.environ.get("CAREERTRACK_IMPORT_DATABASE_URL", ""))
        if url.drivername != "postgresql+psycopg":
            raise ValueError
        if url.host not in {None, "localhost", "127.0.0.1", "::1"}:
            raise ValueError  # No external infrastructure in this authorized release.
        if url.query.get("host") and not url.query["host"].startswith("/"):
            raise ValueError
        engine = sa.create_engine(url, hide_parameters=True, echo=False)
        report = run_import(
            engine,
            source=args.source,
            owner_id=args.owner,
            source_id=args.source_id,
            commit=args.apply,
            legacy_timezone=args.legacy_timezone,
        )
    except KeyboardInterrupt:
        report = {
            "status": "interrupted",
            "imported": None,
            "commit_outcome": "unknown_verify_by_dry_run",
        }
    except Exception:
        report = {
            "status": "rejected",
            "code": "configuration_or_operation_failed",
            "imported": None,
        }
    finally:
        if engine is not None:
            engine.dispose()
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return (
        0
        if report["status"] in {"preview", "committed"}
        else (130 if report["status"] == "interrupted" else 2)
    )


if __name__ == "__main__":
    raise SystemExit(main())
