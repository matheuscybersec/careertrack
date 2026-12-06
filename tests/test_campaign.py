"""F05 real restricted PostgreSQL, exclusively synthetic data and provider doubles."""

import csv
import io
from datetime import UTC, datetime, timedelta

import pytest
from test_authentication import CLIENT_BASE, ORIGIN, login
from test_authentication import crypto as crypto
from test_authentication import web as web
from test_rls import accounts as accounts

from careertrack.applications import ApplicationService, InvalidInput
from careertrack.campaign import CampaignService
from careertrack.models import Application, ApplicationEvent


@pytest.fixture
def campaign(accounts):
    return CampaignService(accounts.authorization)


@pytest.mark.parametrize("goal", [0, 10001, True, "80", -1])
def test_invalid_goal(accounts, campaign, goal):
    with pytest.raises(InvalidInput):
        campaign.preferences(accounts.a, goal=goal)


def test_preferences_persist_and_are_isolated(accounts, campaign):
    campaign.preferences(accounts.a, goal=5, timezone="UTC")
    other = CampaignService(accounts.authorization)
    assert other.preferences(accounts.a)["campaign_goal"] == 5
    assert other.preferences(accounts.b)["campaign_goal"] == 80
    assert other.preferences(accounts.a)["timezone"] == "UTC"
    with pytest.raises(InvalidInput):
        campaign.preferences(accounts.a, timezone="not/a/timezone")


def test_cohort_filters_and_pending(accounts, campaign):
    service = ApplicationService(accounts.authorization)
    row = service.create(
        accounts.a,
        {
            "company": "Filtered",
            "role": "Dev",
            "professional_area": "Cybersecurity",
            "platform": "GitHub",
            "level": "Pleno",
            "classification": "A",
            "work_mode": "Remoto",
            "application_date": "2026-01-02",
            "next_action": "Retornar contato",
            "next_action_date": "2026-01-03",
        },
    )
    filters = dict(
        start="2026-01-02",
        end="2026-01-02",
        professional_area=["Cybersecurity"],
        platform=["GitHub"],
        level=["Pleno", "Sênior"],
        classification=["A"],
        work_mode=["Remoto"],
    )
    assert service.list(accounts.a, **filters)["total"] == 1
    assert service.list(accounts.b, **filters)["total"] == 0
    assert len(campaign.next_actions(accounts.a, overdue=True)) == 1
    assert campaign.indicators(accounts.a, filters=filters)["counts"]["total"] == 1
    service.archive(accounts.a, row["id"], row["version"])
    assert campaign.next_actions(accounts.a, overdue=True) == []
    assert service.list(accounts.a, **filters)["total"] == 0
    assert campaign.indicators(accounts.a, filters=filters)["counts"]["total"] == 1


@pytest.mark.parametrize(
    "filters",
    [
        dict(start="bad"),
        dict(start="2026-02-01", end="2026-01-01"),
        dict(level=["Inventado"]),
        dict(platform="untrusted"),
        dict(archived="true"),
        dict(owner_id="forbidden"),
        dict(start=4),
    ],
)
def test_bad_filters(accounts, campaign, filters):
    with pytest.raises(InvalidInput):
        campaign.indicators(accounts.a, filters=filters)


def test_metrics_denominators_and_first_reliable_event(accounts, campaign):
    with accounts.authorization.transaction(accounts.a) as scope:
        r = scope.get(Application, accounts.apps[0])
        r.had_response = r.had_hr = r.had_technical = r.had_offer = True
        r.status = "Contratado"
        scope._session.add_all(
            [
                ApplicationEvent(
                    application_id=r.id,
                    owner_id=accounts.a.user_id,
                    event_type="response",
                    effective_at=datetime(2026, 1, 3, tzinfo=UTC),
                ),
                ApplicationEvent(
                    application_id=r.id,
                    owner_id=accounts.a.user_id,
                    event_type="hr",
                    effective_at=datetime(2026, 1, 5, tzinfo=UTC),
                ),
                ApplicationEvent(
                    application_id=r.id,
                    owner_id=accounts.a.user_id,
                    event_type="technical",
                    effective_at=datetime(2026, 1, 8, tzinfo=UTC),
                ),
                ApplicationEvent(
                    application_id=r.id,
                    owner_id=accounts.a.user_id,
                    event_type="milestone_correction",
                    effective_at=datetime(2026, 1, 2, tzinfo=UTC),
                ),
            ]
        )
    campaign.preferences(accounts.a, timezone="UTC", goal=1)
    result = campaign.indicators(accounts.a)
    assert result["counts"]["interviews"] == 1
    assert result["counts"]["active"] == 0 and result["counts"]["closed"] == 1
    assert result["rates"]["offers"] == {"count": 1, "denominator": 1, "percent": 100}
    assert result["latency"]["response"] == {"eligible": 1, "mean_days": 2}
    assert result["latency"]["interview"] == {"eligible": 1, "mean_days": 4}
    assert result["goal"]["estimated_weeks_remaining"] == 0
    assert campaign.indicators(accounts.b)["counts"]["responses"] == 0
    assert campaign.indicators(accounts.b)["latency"]["response"]["mean_days"] is None


def test_empty_goal_overflow_and_no_inference(accounts, campaign):
    empty = campaign.indicators(accounts.a, filters={"start": "1900-01-01", "end": "1900-01-02"})
    assert empty["counts"]["total"] == 0 and empty["goal"]["weekly_pace"] == 0
    assert empty["goal"]["estimated_weeks_remaining"] is None
    assert empty["rates"]["offers"]["percent"] == 0
    service = ApplicationService(accounts.authorization)
    r = service.create(accounts.a, {"company": "Direct hire", "role": "Dev"})
    service.change_status(accounts.a, r["id"], r["version"], "Contratado")
    campaign.preferences(accounts.a, goal=1)
    result = campaign.indicators(accounts.a)
    assert result["counts"]["hired"] == 1 and result["counts"]["responses"] == 0
    assert result["counts"]["offers"] == 0
    assert result["goal"]["percent"] == 200 and result["goal"]["bar_percent"] == 100


@pytest.mark.parametrize("text", ["=SUM(1)", " +cmd", "\t@danger", "\rtext", "\x1b-1"])
def test_csv_all_filtered_formula_and_owner(accounts, campaign, text):
    service = ApplicationService(accounts.authorization)
    row = service.create(
        accounts.a,
        {
            "company": "CSV",
            "role": "CSV synthetic",
            "platform": text,
            "notes": 'Texto, com "aspas"\nAção',
        },
    )
    data = campaign.export_csv(accounts.a)
    assert data.startswith("\ufeff")
    rows = list(csv.DictReader(io.StringIO(data.lstrip("\ufeff"))))
    own = [r for r in rows if r["id"] == str(row["id"])][0]
    assert own["platform"] == "'" + text
    assert own["notes"] == 'Texto, com "aspas"\nAção'
    assert "owner_id" not in own and "legacy_source_fingerprint" not in own
    other = campaign.export_csv(accounts.b)
    assert str(row["id"]) not in other
    filtered = campaign.export_csv(accounts.a, filters={"search": "no match"})
    assert len(list(csv.DictReader(io.StringIO(filtered.lstrip("\ufeff"))))) == 0


def test_followup_without_date_is_not_overdue(accounts, campaign):
    service = ApplicationService(accounts.authorization)
    service.create(accounts.a, {"company": "Follow", "role": "Dev", "next_action": "Checar"})
    assert len(campaign.next_actions(accounts.a)) == 1
    assert campaign.next_actions(accounts.a, overdue=True) == []
    with pytest.raises(InvalidInput):
        service.create(accounts.a, {"company": "Bad", "role": "Dev", "next_action_date": "bad"})


def test_http_preferences_csv_privacy_and_csrf(web):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    csrf = client.get("/auth/status", base_url=CLIENT_BASE).json["csrf"]
    headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
    assert (
        client.patch("/api/preferences", base_url=CLIENT_BASE, json={"goal": 2}).status_code == 403
    )
    assert (
        client.patch(
            "/api/preferences", base_url=CLIENT_BASE, headers=headers, json={"goal": 2}
        ).status_code
        == 200
    )
    assert client.get("/api/indicators?owner_id=forbidden", base_url=CLIENT_BASE).status_code == 400
    assert client.get("/api/export.csv?mode=all", base_url=CLIENT_BASE).data.startswith(
        b"\xef\xbb\xbf"
    )
    exported = client.get("/api/account/export", base_url=CLIENT_BASE).json
    assert set(exported) == {"format", "profile", "preferences", "applications", "events"}
    assert (
        client.post(
            "/api/account/deletion",
            base_url=CLIENT_BASE,
            headers=headers,
            json={"confirmed": False},
        ).status_code
        == 400
    )
    result = client.post(
        "/api/account/deletion", base_url=CLIENT_BASE, headers=headers, json={"confirmed": True}
    )
    assert result.status_code == 200 and result.json["external_identity_deleted"] is False
    assert client.get("/api/account", base_url=CLIENT_BASE).status_code == 401


def test_unicode_formula_prefixes_and_due_today(accounts, campaign):
    from careertrack.applications import csv_text

    for text in ["\ufeff=SUM(1)", "\u00a0+1", "\u200b@SUM(1)"]:
        assert csv_text(text) == "'" + text
    campaign.preferences(accounts.a, timezone="UTC")
    service = ApplicationService(accounts.authorization)
    service.create(
        accounts.a,
        {
            "company": "Due today",
            "role": "Dev",
            "next_action": "Check",
            "next_action_date": datetime.now(UTC).date().isoformat(),
        },
    )
    assert campaign.next_actions(accounts.a, overdue=True) == []


@pytest.mark.parametrize("operation", ["revoke", "stale-deletion"])
def test_http_session_revocation_and_recent_login_requirement(web, operation):
    from test_authentication import sid

    from careertrack.auth_sessions import digest
    from careertrack.security_models import ServerSession

    app, auth, provider = web
    client = app.test_client()
    login(client)
    csrf = client.get("/auth/status", base_url=CLIENT_BASE).json["csrf"]
    headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
    if operation == "stale-deletion":
        with auth.store.database.transaction() as session:
            row = session.get(ServerSession, digest(sid(client)))
            payload = auth.store.open(row.sealed)
            payload["authenticated_at"] = (datetime.now(UTC) - timedelta(minutes=6)).timestamp()
            row.sealed = auth.store.seal(payload)
        response = client.post(
            "/api/account/deletion", base_url=CLIENT_BASE, headers=headers, json={"confirmed": True}
        )
        assert response.status_code == 403
        assert client.get("/api/account", base_url=CLIENT_BASE).status_code == 200
    else:
        response = client.post(
            "/api/account/revoke-sessions",
            base_url=CLIENT_BASE,
            headers=headers,
            json={"confirmed": True},
        )
        assert response.status_code == 200 and response.json["sessions_revoked"]
        assert client.get("/api/account", base_url=CLIENT_BASE).status_code == 401
