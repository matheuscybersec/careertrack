"""Atomic import with preview, conflict detection and sanitized reports."""

import sqlite3
from datetime import UTC, datetime
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

import sqlalchemy as sa
from sqlalchemy.orm import Session

from ..models import Application, AppUser, DeletionRequest
from .reader import ImportProblem, check_source, open_source, read_rows, source_hash
from .validation import NEW_NULL_FIELDS, convert_row, fingerprint, target_fingerprint


class Rejected(Exception):
    pass


def run_import(
    engine, *, source, owner_id, source_id, commit=False, legacy_timezone=None, reference_date=None
):
    path = None
    write_attempted = False
    report = {
        "format": "careertrack-import-v1",
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "status": "rejected",
        "dry_run": not commit,
        "commit_outcome": "not_applied",
        "source_rows": 0,
        "target_rows_before": None,
        "target_rows_after": None,
        "new": 0,
        "identical": 0,
        "conflicts": 0,
        "invalid": 0,
        "imported": 0,
        "problems": [],
        "warnings": [],
    }

    def problem(code, row=None):
        entry = {"code": code}
        if row is not None:
            entry["row"] = row
        report["problems"].append(entry)

    try:
        owner, stable_id = UUID(str(owner_id)), UUID(str(source_id))
        url = engine.url
        if (
            url.drivername != "postgresql+psycopg"
            or url.host not in {None, "localhost", "127.0.0.1", "::1"}
            or set(url.query) - {"host", "port"}
            or (
                url.query.get("host")
                and (not url.query["host"].startswith("/") or "," in url.query["host"])
            )
        ):
            raise ImportProblem("local_postgresql_required")
        if url.host is None and not url.query.get("host"):
            raise ImportProblem("explicit_local_host_required")
        report["source_id"] = str(stable_id)
        if legacy_timezone is not None:
            ZoneInfo(legacy_timezone)
        today = (
            reference_date or datetime.now(ZoneInfo(legacy_timezone or "America/Sao_Paulo")).date()
        )
        path = check_source(source)
        report["source_sha256_before"] = source_hash(path)
        namespace = "sqlite:" + str(stable_id)
        with open_source(path) as connection:
            rows = read_rows(connection)
            report["source_rows"] = len(rows)
            validated = []
            for ordinal, row in enumerate(rows, 1):
                data, errors, warnings = convert_row(
                    row, today=today, legacy_timezone=legacy_timezone
                )
                report["warnings"].extend({"row": ordinal, "code": code} for code in warnings)
                if errors:
                    report["invalid"] += 1
                    for code in errors:
                        problem(code, ordinal)
                else:
                    validated.append((ordinal, data))
            with Session(engine, expire_on_commit=False) as session:
                with session.begin():
                    session.execute(
                        sa.text("SELECT set_config('app.user_id', :owner, true)"),
                        {"owner": str(owner)},
                    )
                    current_role = session.execute(sa.text("SELECT current_user")).scalar_one()
                    if current_role != "ct_importer":
                        problem("unsafe_import_role")
                        raise Rejected
                    if session.get(DeletionRequest, owner) is not None:
                        problem("owner_missing_or_inactive")
                        raise Rejected
                    # Serialize imports for this owner, including distinct source IDs. This also
                    # prevents account deletion racing the batch, without trusting a browser ID.
                    account = session.scalar(
                        sa.select(AppUser).where(AppUser.id == owner).with_for_update()
                    )
                    if account is None or account.state != "active":
                        problem("owner_missing_or_inactive")
                        raise Rejected
                    role = session.execute(
                        sa.text(
                            "SELECT r.rolsuper OR r.rolbypassrls OR r.rolcreaterole "
                            "OR r.rolcreatedb OR "
                            "EXISTS (SELECT 1 FROM pg_auth_members m "
                            "WHERE m.member=r.oid) OR "
                            "EXISTS (SELECT 1 FROM pg_namespace n "
                            "WHERE n.nspname='careertrack' "
                            "AND n.nspowner=r.oid) OR EXISTS "
                            "(SELECT 1 FROM pg_tables t WHERE t.schemaname='careertrack' AND "
                            "t.tableowner=current_user) FROM pg_roles r "
                            "WHERE r.rolname=current_user"
                        )
                    ).scalar_one()
                    if role:
                        problem("unsafe_import_role")
                        raise Rejected
                    existing = session.scalars(
                        sa.select(Application)
                        .where(
                            Application.owner_id == owner, Application.legacy_source == namespace
                        )
                        .with_for_update()
                    ).all()
                    report["target_rows_before"] = len(existing)
                    by_id = {item.legacy_id: item for item in existing}
                    additions = []
                    for ordinal, data in validated:
                        digest = fingerprint(data)
                        current = by_id.get(data["legacy_id"])
                        if current is not None:
                            if current.legacy_source_fingerprint != digest:
                                report["conflicts"] += 1
                                problem("source_changed_or_untracked", ordinal)
                            elif current.legacy_target_fingerprint != target_fingerprint(current):
                                report["conflicts"] += 1
                                problem("destination_changed", ordinal)
                            else:
                                report["identical"] += 1
                        else:
                            report["new"] += 1
                            application = Application(
                                **data,
                                id=uuid4(),
                                owner_id=owner,
                                legacy_source=namespace,
                                version=1,
                                **{field: None for field in NEW_NULL_FIELDS},
                            )
                            application.legacy_source_fingerprint = digest
                            application.legacy_target_fingerprint = target_fingerprint(application)
                            additions.append(application)
                    if report["invalid"] or report["conflicts"]:
                        raise Rejected
                    if commit:
                        for item in additions:
                            write_attempted = True
                            session.add(item)
                            session.flush()  # Failure at any point rolls the entire batch back.
                    observed_count = session.scalar(
                        sa.select(sa.func.count())
                        .select_from(Application)
                        .where(
                            Application.owner_id == owner, Application.legacy_source == namespace
                        )
                    )
                    expected_count = len(existing) + (len(additions) if commit else 0)
                    if observed_count != expected_count:
                        raise ImportProblem("destination_count_mismatch")
                    report["target_rows_after"] = observed_count
                    if check_source(path) != path:
                        raise ImportProblem("source_changed")
                    report["source_sha256_after"] = source_hash(path)
                    if report["source_sha256_after"] != report["source_sha256_before"]:
                        raise ImportProblem("source_changed")
                report["status"] = "committed" if commit else "preview"
                report["imported"] = len(additions) if commit else 0
                report["commit_outcome"] = "applied" if commit else "not_applied"
    except Rejected:
        report["target_rows_after"] = report["target_rows_before"]
    except ImportProblem as error:
        report["target_rows_after"] = report["target_rows_before"]
        problem(str(error))
    except (ValueError, KeyError):
        problem("invalid_arguments")
    except (OSError, sqlite3.Error, sa.exc.SQLAlchemyError):
        problem("source_or_persistence_failed")
        if write_attempted:
            report["target_rows_after"] = None
            report["imported"] = None
            report["commit_outcome"] = "unknown_verify_by_dry_run"
    if (
        path is not None
        and "source_sha256_before" in report
        and "source_sha256_after" not in report
    ):
        try:
            report["source_sha256_after"] = source_hash(path)
        except OSError:
            problem("source_verification_failed")
    # No paths, URLs, exception messages, row values or credentials in the report.
    return report
