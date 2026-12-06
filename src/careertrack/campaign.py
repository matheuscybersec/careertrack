"""Owner-scoped F05 operations, export and cohort metrics; no global account cache."""

import csv
import io
import math
from collections import Counter, defaultdict
from datetime import date, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import sqlalchemy as sa

from .applications import InvalidInput, csv_text, record
from .domain import CLASSIFICATIONS, LEVELS, STATUSES, WORK_MODES
from .models import Application, ApplicationEvent, UserPreference

DIMENSIONS = {
    "professional_area": None,
    "level": LEVELS,
    "platform": None,
    "classification": CLASSIFICATIONS,
    "work_mode": WORK_MODES,
}
ACTIVE = set(STATUSES) - {"Banco de talentos", "Rejeitado", "Desisti", "Contratado"}
CLOSED = {"Rejeitado", "Desisti", "Contratado"}
INTERVIEWS = {"Entrevista RH", "Entrevista técnica", "Entrevista final"}


def parse_day(value):
    try:
        return date.fromisoformat(value) if isinstance(value, str) else value
    except ValueError:
        raise InvalidInput() from None


def cohort(
    scope,
    *,
    search="",
    statuses=(),
    archived=False,
    start=None,
    end=None,
    overdue=False,
    today=None,
    **dimensions,
):
    start, end = parse_day(start), parse_day(end)
    if (
        not isinstance(search, str)
        or len(search) > 200
        or type(archived) is not bool
        or type(overdue) is not bool
        or not isinstance(statuses, (list, tuple))
        or any(s not in STATUSES for s in statuses)
        or dimensions.keys() - DIMENSIONS.keys()
        or any(v is not None and type(v) is not date for v in (start, end))
        or (start and end and start > end)
    ):
        raise InvalidInput()
    query = scope._query(Application)
    if not archived:
        query = query.where(Application.archived_at.is_(None))
    if search:
        query = query.where(
            sa.or_(
                *(
                    getattr(Application, f).icontains(search, autoescape=True)
                    for f in ("company", "role", "professional_area", "notes")
                )
            )
        )
    if statuses:
        query = query.where(Application.status.in_(statuses))
    for key, values in dimensions.items():
        if (
            not isinstance(values, (list, tuple))
            or len(values) > 100
            or any(not isinstance(v, str) or len(v) > 100 for v in values)
            or (DIMENSIONS[key] and any(v not in DIMENSIONS[key] for v in values))
        ):
            raise InvalidInput()
        if values:
            query = query.where(getattr(Application, key).in_(values))
    if start:
        query = query.where(Application.application_date >= start)
    if end:
        query = query.where(Application.application_date <= end)
    if overdue:
        query = query.where(
            Application.next_action.is_not(None),
            Application.next_action_date < today,
            Application.archived_at.is_(None),
        )
    return query


class CampaignService:
    def __init__(self, authorization):
        self.authorization = authorization

    def preferences(self, context, *, goal=None, timezone=None, locale=None):
        with self.authorization.transaction(context) as scope:
            pref = scope.get(UserPreference, context.user_id)
            if goal is not None:
                if type(goal) is not int or not 1 <= goal <= 10000:
                    raise InvalidInput()
                pref.campaign_goal = goal
            if timezone is not None:
                try:
                    if not isinstance(timezone, str) or len(timezone) > 64:
                        raise ValueError()
                    ZoneInfo(timezone)
                except (ZoneInfoNotFoundError, ValueError):
                    raise InvalidInput() from None
                pref.timezone = timezone
            if locale is not None:
                if locale != "pt-BR":
                    raise InvalidInput()
                pref.locale = locale
            scope._session.flush()
            return {
                "campaign_goal": pref.campaign_goal,
                "timezone": pref.timezone,
                "locale": pref.locale,
            }

    def export_csv(self, context, *, filters=None):
        with self.authorization.transaction(context) as scope:
            pref = scope.get(UserPreference, context.user_id)
            today = datetime.now(ZoneInfo(pref.timezone)).date()
            query = cohort(
                scope, today=today, **(filters if filters is not None else {"archived": True})
            )
            rows = scope._session.scalars(
                query.order_by(Application.application_date, Application.id)
            )
            output = io.StringIO(newline="")
            writer = csv.writer(output, lineterminator="\r\n")
            fields = [
                c.name
                for c in Application.__table__.columns
                if c.name
                not in {
                    "owner_id",
                    "legacy_id",
                    "legacy_source",
                    "legacy_source_fingerprint",
                    "legacy_target_fingerprint",
                }
            ]
            writer.writerow(fields)
            for row in rows:

                def cell(value):
                    if value is None:
                        return ""
                    if isinstance(value, str):
                        return csv_text(value)
                    if isinstance(value, (date, datetime)):
                        return value.isoformat()
                    if isinstance(value, bool):
                        return "1" if value else "0"
                    return str(value)

                writer.writerow([cell(getattr(row, key)) for key in fields])
            return "\ufeff" + output.getvalue()

    def next_actions(self, context, *, overdue=False):
        with self.authorization.transaction(context) as scope:
            pref = scope.get(UserPreference, context.user_id)
            today = datetime.now(ZoneInfo(pref.timezone)).date()
            query = cohort(scope, overdue=overdue, today=today).where(
                Application.next_action.is_not(None)
            )
            return [
                dict(record(r), overdue=bool(r.next_action_date and r.next_action_date < today))
                for r in scope._session.scalars(
                    query.order_by(Application.next_action_date.asc().nulls_last(), Application.id)
                )
            ]

    def date_cohort(self, context, start, end):
        return self.indicators(context, filters={"start": start, "end": end})

    def indicators(self, context, *, filters=None):
        filters = {"archived": True, **(filters or {})}
        with self.authorization.transaction(context) as scope:
            pref = scope.get(UserPreference, context.user_id)
            zone = ZoneInfo(pref.timezone)
            today = datetime.now(zone).date()
            query = cohort(scope, today=today, **filters)
            rows = list(scope._session.scalars(query))
            ids = [r.id for r in rows]
            events = (
                list(
                    scope._session.scalars(
                        scope._query(ApplicationEvent).where(
                            ApplicationEvent.application_id.in_(ids)
                        )
                    )
                )
                if ids
                else []
            )
            total = len(rows)

            def interviews(r):
                return r.had_hr or r.had_technical or r.had_final

            counts = {
                "total": total,
                "active": sum(r.status in ACTIVE for r in rows),
                "closed": sum(r.status in CLOSED for r in rows),
                "talent_pool": sum(r.status == "Banco de talentos" for r in rows),
                "responses": sum(r.had_response for r in rows),
                "no_response": sum(not r.had_response for r in rows),
                "tests": sum(r.had_test for r in rows),
                "interviews": sum(interviews(r) for r in rows),
                "offers": sum(r.had_offer for r in rows),
                "hired": sum(r.status == "Contratado" for r in rows),
            }
            rates = {
                key: {
                    "count": counts[key],
                    "denominator": total,
                    "percent": counts[key] * 100 / total if total else 0,
                }
                for key in ("responses", "tests", "interviews", "offers", "hired")
            }
            distributions = {
                key: dict(sorted(Counter(getattr(r, key) or "Não informado" for r in rows).items()))
                for key in (
                    "status",
                    "platform",
                    "professional_area",
                    "level",
                    "classification",
                    "work_mode",
                )
            }
            weekly, monthly = Counter(), Counter()
            for row in rows:
                year, week, _ = row.application_date.isocalendar()
                weekly[f"{year}-W{week:02}"] += 1
                monthly[row.application_date.strftime("%Y-%m")] += 1
            platforms = {}
            for platform in distributions["platform"]:
                group = [r for r in rows if (r.platform or "Não informado") == platform]
                count = sum(r.had_response for r in group)
                platforms[platform] = {
                    "responses": count,
                    "denominator": len(group),
                    "percent": count * 100 / len(group),
                }
            events_by_application = defaultdict(list)
            for event in events:
                events_by_application[event.application_id].append(event)
            companies = {row.id: row.company for row in rows}
            delays = {"response": [], "interview": []}
            for row in rows:
                for kind in delays:
                    candidates = []
                    for event in events_by_application[row.id]:
                        if event.effective_at is None:
                            continue
                        is_interview = event.event_type in {"hr", "technical", "final"} or (
                            event.event_type == "status_change" and event.new_status in INTERVIEWS
                        )
                        is_response = (
                            is_interview
                            or event.event_type in {"response", "test", "offer"}
                            or (
                                event.event_type == "status_change"
                                and event.new_status in INTERVIEWS | {"Teste", "Oferta"}
                            )
                        )
                        effective = event.effective_at.astimezone(zone).date()
                        if (
                            is_interview if kind == "interview" else is_response
                        ) and row.application_date <= effective <= today:
                            candidates.append(effective)
                    if candidates:
                        delays[kind].append((min(candidates) - row.application_date).days)
            start = parse_day(filters.get("start")) or min(
                (r.application_date for r in rows), default=today
            )
            end = min(parse_day(filters.get("end")) or today, today)
            weeks = max(1, ((end - start).days + 1) / 7)
            pace = total / weeks
            remaining = max(0, pref.campaign_goal - total)
            actions = [
                dict(record(r), overdue=bool(r.next_action_date and r.next_action_date < today))
                for r in rows
                if r.next_action and not r.archived_at
            ]
            actions.sort(key=lambda r: (r["next_action_date"] or date.max, str(r["id"])))
            return {
                "counts": counts,
                "rates": rates,
                "distributions": distributions,
                "weekly": dict(sorted(weekly.items())),
                "monthly": dict(sorted(monthly.items())),
                "response_by_platform": platforms,
                "latency": {
                    k: {"eligible": len(v), "mean_days": sum(v) / len(v) if v else None}
                    for k, v in delays.items()
                },
                "goal": {
                    "target": pref.campaign_goal,
                    "completed": total,
                    "percent": total * 100 / pref.campaign_goal,
                    "bar_percent": min(100, total * 100 / pref.campaign_goal),
                    "weekly_pace": pace,
                    "weeks_observed": weeks,
                    "estimated_weeks_remaining": 0
                    if not remaining
                    else math.ceil(remaining / pace)
                    if pace
                    else None,
                },
                "next_actions": actions,
                "recent_activity": sorted(
                    [
                        {
                            "type": e.event_type,
                            "company": companies[e.application_id],
                            "old_status": e.old_status,
                            "new_status": e.new_status,
                            "recorded_at": e.recorded_at,
                        }
                        for e in events
                    ]
                    + [
                        {
                            "type": "application_created",
                            "company": r.company,
                            "recorded_at": r.created_at,
                        }
                        for r in rows
                    ],
                    key=lambda value: value["recorded_at"],
                    reverse=True,
                )[:8],
                "includes_archived": filters["archived"],
                "timezone": pref.timezone,
            }
