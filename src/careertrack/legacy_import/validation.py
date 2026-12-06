"""Lossless legacy conversion. Never infer missing history or normalize user text."""

import hashlib
import json
import re
from datetime import UTC, date, datetime
from urllib.parse import urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo

from ..domain import CLASSIFICATIONS, LEVELS, STATUSES
from .reader import BOOL_FIELDS, FIELD_MAP

NEW_NULL_FIELDS = (
    "work_mode",
    "employment_type",
    "location",
    "salary_min",
    "salary_max",
    "currency",
    "salary_period",
    "next_action",
    "next_action_date",
    "archived_at",
)
TARGET_FIELDS = (
    tuple(FIELD_MAP.values()) + NEW_NULL_FIELDS + ("id", "owner_id", "legacy_source", "version")
)


def fingerprint(payload):
    def convert(value):
        if isinstance(value, datetime):
            return value.astimezone(UTC).isoformat(timespec="microseconds")
        if isinstance(value, (date, UUID)):
            return str(value)
        if value is not None and not isinstance(value, (str, bool, int)):
            return str(value)
        return value

    serialized = json.dumps(
        {k: convert(v) for k, v in payload.items()},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def target_fingerprint(application):
    return fingerprint({key: getattr(application, key) for key in TARGET_FIELDS})


def valid_url(value):
    if value is None or value == "":
        return True
    if not isinstance(value, str) or value != value.strip() or len(value) > 2048:
        return False
    if any(ord(char) < 33 or ord(char) == 127 for char in value):
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and (parsed.port is None or 0 < parsed.port < 65536)
        )
    except ValueError:
        return False


def parse_timestamp(value, legacy_timezone):
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp_missing")
    if not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", value):
        raise ValueError("timestamp_invalid")
    fraction = re.search(r"[.,](\d+)", value)
    if fraction and len(fraction.group(1)) > 6:
        raise ValueError("timestamp_precision")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("timestamp_invalid") from None
    if parsed.tzinfo is None:
        if not legacy_timezone:
            raise ValueError("timestamp_timezone_required")
        zone = ZoneInfo(legacy_timezone)
        first = parsed.replace(tzinfo=zone, fold=0)
        second = parsed.replace(tzinfo=zone, fold=1)
        if first.astimezone(UTC).astimezone(zone).replace(tzinfo=None) != parsed:
            raise ValueError("timestamp_nonexistent")
        if first.utcoffset() != second.utcoffset():
            raise ValueError("timestamp_ambiguous")
        parsed = first
    return parsed.astimezone(UTC)


def convert_row(row, *, today, legacy_timezone=None):
    errors, warnings = [], []
    data = {destination: row[source] for source, destination in FIELD_MAP.items()}
    if type(data["legacy_id"]) is not int or not 0 < data["legacy_id"] <= 9223372036854775807:
        errors.append("invalid_legacy_id")
    limits = {
        "company": 200,
        "role": 200,
        "professional_area": 100,
        "platform": 100,
        "notes": 5000,
        "vacancy_url": 2048,
    }
    for field, limit in limits.items():
        value = data[field]
        if value is None and field not in {"company", "role"}:
            continue
        if (
            not isinstance(value, str)
            or len(value) > limit
            or "\x00" in value
            or (field in {"company", "role"} and not value.strip())
        ):
            errors.append("invalid_" + field)
    for field, allowed, optional in (
        ("level", LEVELS, True),
        ("classification", CLASSIFICATIONS, True),
        ("status", STATUSES, False),
    ):
        if data[field] not in allowed and not (optional and data[field] is None):
            errors.append("invalid_" + field)
    for source in BOOL_FIELDS:
        value = row[source]
        if type(value) is not int or value not in (0, 1):
            errors.append("invalid_boolean")
        else:
            data[FIELD_MAP[source]] = bool(value)
    value = data["application_date"]
    try:
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError
        data["application_date"] = date.fromisoformat(value)
        if data["application_date"] > today:
            errors.append("future_application_date")
    except ValueError:
        errors.append("invalid_application_date")
    if not valid_url(data["vacancy_url"]):
        errors.append("invalid_url")
    for field in ("created_at", "updated_at"):
        try:
            data[field] = parse_timestamp(data[field], legacy_timezone)
        except ValueError as error:
            errors.append(str(error))
    if all(isinstance(data[f], datetime) for f in ("created_at", "updated_at")):
        if data["updated_at"] < data["created_at"]:
            errors.append("timestamp_order")
    if (
        any(
            data.get(f) is True
            for f in ("had_test", "had_hr", "had_technical", "had_final", "had_offer")
        )
        and data.get("had_response") is False
    ):
        warnings.append("nonlinear_milestones_preserved")
    return data, sorted(set(errors)), warnings
