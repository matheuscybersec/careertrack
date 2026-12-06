"""F03 domain services and owner repository. No web-selected ownership."""

import csv
import io
import unicodedata
from datetime import UTC, date, datetime
from zoneinfo import ZoneInfo

import sqlalchemy as sa

from .domain import CLASSIFICATIONS, EMPLOYMENT_TYPES, LEVELS, STATUSES, WORK_MODES
from .legacy_import.validation import valid_url
from .models import Application, ApplicationEvent, UserPreference
from .money import validate_salary


class InvalidInput(Exception):
    pass


class VersionConflict(Exception):
    pass


class DuplicateConfirmation(Exception):
    pass


TEXT = {
    "company": 200,
    "role": 200,
    "professional_area": 100,
    "platform": 100,
    "location": 100,
    "notes": 5000,
    "vacancy_url": 2048,
    "next_action": 300,
}
DOMAINS = {
    "level": LEVELS,
    "classification": CLASSIFICATIONS,
    "work_mode": WORK_MODES,
    "employment_type": EMPLOYMENT_TYPES,
}
SALARY = {"salary_min", "salary_max", "currency", "salary_period"}
FIELDS = (
    set(TEXT) | set(DOMAINS) | SALARY | {"application_date", "contact_made", "next_action_date"}
)
MILESTONES = {
    "Teste": "had_test",
    "Entrevista RH": "had_hr",
    "Entrevista técnica": "had_technical",
    "Entrevista final": "had_final",
    "Oferta": "had_offer",
}


def normalized(value):
    return " ".join(value.casefold().split())


def validate(data, today):
    if not isinstance(data, dict) or not data.keys() <= FIELDS:
        raise InvalidInput()
    result = dict(data)
    for key, value in result.items():
        if key in TEXT:
            if value is None and key not in {"company", "role"}:
                continue
            if not isinstance(value, str) or len(value) > TEXT[key] or "\x00" in value:
                raise InvalidInput()
            if key in {"company", "role"}:
                result[key] = value.strip()
                if not result[key]:
                    raise InvalidInput()
        elif key == "contact_made" and type(value) is not bool:
            raise InvalidInput()
        elif key in DOMAINS and value is not None and value not in DOMAINS[key]:
            raise InvalidInput()
        elif key in {"application_date", "next_action_date"}:
            if key == "next_action_date" and value is None:
                continue
            try:
                result[key] = date.fromisoformat(value) if isinstance(value, str) else value
                if type(result[key]) is not date or (
                    key == "application_date" and result[key] > today
                ):
                    raise ValueError()
            except (ValueError, TypeError):
                raise InvalidInput() from None
    if SALARY & result.keys():
        try:
            values = validate_salary(
                *(result.get(k) for k in ("salary_min", "salary_max", "currency", "salary_period"))
            )
            result.update(zip(("salary_min", "salary_max", "currency", "salary_period"), values))
        except ValueError:
            raise InvalidInput() from None
    if not valid_url(result.get("vacancy_url")):
        raise InvalidInput()
    return result


def record(row):
    fields = [
        c.name
        for c in Application.__table__.columns
        if c.name
        not in {
            "owner_id",
            "legacy_source",
            "legacy_id",
            "legacy_source_fingerprint",
            "legacy_target_fingerprint",
        }
    ]
    return {key: getattr(row, key) for key in fields}


class ApplicationRepository:
    def __init__(self, scope):
        self.scope = scope

    def query(self):
        return self.scope._query(Application)

    def get(self, identifier):
        return self.scope.get(Application, identifier)

    def duplicates(self, company, role, exclude=None):
        # Account lock in Authorization serializes check+write, including concurrent creates.
        query = self.query().with_only_columns(
            Application.id, Application.company, Application.role
        )
        if exclude is not None:
            query = query.where(Application.id != exclude)
        return [
            r
            for r in self.scope._session.execute(query)
            if normalized(r.company) == normalized(company)
            and normalized(r.role) == normalized(role)
        ]


class ApplicationService:
    def __init__(self, authorization):
        self.authorization = authorization

    def create(self, context, data, *, confirm_duplicate=False):
        if type(confirm_duplicate) is not bool:
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            pref = scope.get(UserPreference, context.user_id)
            today = datetime.now(ZoneInfo(pref.timezone)).date()
            values = validate(data, today)
            if not {"company", "role"} <= values.keys():
                raise InvalidInput()
            values.setdefault("application_date", today)
            repo = ApplicationRepository(scope)
            if repo.duplicates(values["company"], values["role"]) and not confirm_duplicate:
                raise DuplicateConfirmation()
            row = Application(owner_id=context.user_id, status="Candidatado", **values)
            scope._session.add(row)
            scope._session.flush()
            return record(row)

    def get(self, context, identifier):
        with self.authorization.transaction(context) as scope:
            return record(ApplicationRepository(scope).get(identifier))

    def update(self, context, identifier, version, data, *, confirm_duplicate=False):
        if type(confirm_duplicate) is not bool:
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            repo = ApplicationRepository(scope)
            row = repo.get(identifier)
            self.version(row, version)
            pref = scope.get(UserPreference, context.user_id)
            if isinstance(data, dict) and SALARY & data.keys():
                data = {**{k: getattr(row, k) for k in SALARY}, **data}
            values = validate(data, datetime.now(ZoneInfo(pref.timezone)).date())
            company, role = values.get("company", row.company), values.get("role", row.role)
            if repo.duplicates(company, role, row.id) and not confirm_duplicate:
                raise DuplicateConfirmation()
            for key, value in values.items():
                setattr(row, key, value)
            scope._session.flush()
            return record(row)

    @staticmethod
    def version(row, expected):
        if type(expected) is not int or expected < 1:
            raise InvalidInput()
        if row.version != expected:
            raise VersionConflict()

    def change_status(self, context, identifier, version, status):
        if status not in STATUSES:
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            row = scope.get(Application, identifier)
            self.version(row, version)
            if row.status != status:
                old = row.status
                row.status = status
                if status in MILESTONES:
                    row.had_response = True
                    setattr(row, MILESTONES[status], True)
                scope._session.add(
                    ApplicationEvent(
                        application_id=row.id,
                        owner_id=context.user_id,
                        event_type="status_change",
                        old_status=old,
                        new_status=status,
                        effective_at=datetime.now(UTC),
                    )
                )
                scope._session.flush()
            return record(row)

    def correct_milestones(self, context, identifier, version, changes):
        allowed = {"had_response", *MILESTONES.values()}
        if (
            not isinstance(changes, dict)
            or not changes
            or not changes.keys() <= allowed
            or any(type(v) is not bool for v in changes.values())
        ):
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            row = scope.get(Application, identifier)
            self.version(row, version)
            for key, value in changes.items():
                setattr(row, key, value)
            scope._session.add(
                ApplicationEvent(
                    application_id=row.id,
                    owner_id=context.user_id,
                    event_type="milestone_correction",
                    effective_at=datetime.now(UTC),
                    notes="Correção explícita: "
                    + ", ".join(f"{k}={v}" for k, v in sorted(changes.items())),
                )
            )
            scope._session.flush()
            return record(row)

    def archive(self, context, identifier, version, archived=True):
        if type(archived) is not bool:
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            row = scope.get(Application, identifier)
            self.version(row, version)
            row.archived_at = datetime.now(UTC) if archived else None
            scope._session.flush()
            return record(row)

    def delete(self, context, identifier, version, *, confirmed=False):
        if confirmed is not True:
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            row = scope.get(Application, identifier)
            self.version(row, version)
            scope._session.delete(row)
            scope._session.flush()

    def timeline(self, context, identifier):
        with self.authorization.transaction(context) as scope:
            row = scope.get(Application, identifier)
            query = scope._query(ApplicationEvent).where(ApplicationEvent.application_id == row.id)
            query = query.order_by(ApplicationEvent.recorded_at, ApplicationEvent.id)
            return [
                {
                    c.name: getattr(e, c.name)
                    for c in ApplicationEvent.__table__.columns
                    if c.name != "owner_id"
                }
                for e in scope._session.scalars(query)
            ]

    def list(
        self,
        context,
        *,
        search="",
        statuses=(),
        page=1,
        page_size=25,
        order="application_date",
        descending=True,
        archived=False,
        **filters,
    ):
        if (
            not isinstance(search, str)
            or len(search) > 200
            or not isinstance(statuses, (list, tuple))
            or any(s not in STATUSES for s in statuses)
            or type(page) is not int
            or page < 1
            or type(page_size) is not int
            or not 1 <= page_size <= 100
            or order not in {"company", "role", "application_date"}
            or type(descending) is not bool
            or type(archived) is not bool
        ):
            raise InvalidInput()
        with self.authorization.transaction(context) as scope:
            from .campaign import cohort

            pref = scope.get(UserPreference, context.user_id)
            query = cohort(
                scope,
                search=search,
                statuses=statuses,
                archived=archived,
                today=datetime.now(ZoneInfo(pref.timezone)).date(),
                **filters,
            )
            total = scope._session.scalar(sa.select(sa.func.count()).select_from(query.subquery()))
            page = min(page, max(1, (total + page_size - 1) // page_size))
            column = getattr(Application, order)
            query = query.order_by(column.desc() if descending else column.asc(), Application.id)
            return {
                "items": [
                    record(r)
                    for r in scope._session.scalars(
                        query.offset((page - 1) * page_size).limit(page_size)
                    )
                ],
                "total": total,
                "page": page,
                "page_size": page_size,
            }


def csv_text(value):
    """F05 export contract helper; textual cells only, never mutates stored data."""
    if not isinstance(value, str):
        raise InvalidInput()
    offset = 0
    while offset < len(value) and (
        value[offset].isspace() or unicodedata.category(value[offset]) in {"Cc", "Cf"}
    ):
        offset += 1
    significant = value[offset:]
    return (
        "'" + value
        if (
            significant.startswith(("=", "+", "-", "@"))
            or any(c in "\t\r\n" for c in value[: len(value) - len(significant)])
        )
        else value
    )


def csv_row(texts):
    output = io.StringIO(newline="")
    csv.writer(output).writerow([csv_text(value) for value in texts])
    return output.getvalue()
