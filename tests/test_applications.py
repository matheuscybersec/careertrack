"""F03 real PostgreSQL tests, synthetic identities; provider tests remain simulated."""

from concurrent.futures import ThreadPoolExecutor

import pytest
import sqlalchemy as sa
from test_authentication import CLIENT_BASE, ORIGIN, login
from test_authentication import crypto as crypto
from test_authentication import web as web
from test_rls import accounts as accounts

from careertrack.applications import (
    ApplicationService,
    DuplicateConfirmation,
    InvalidInput,
    VersionConflict,
    csv_text,
)
from careertrack.authorization import ResourceUnavailable
from careertrack.models import ApplicationEvent


@pytest.fixture
def service(accounts):
    return ApplicationService(accounts.authorization)


def make(service, context, **values):
    return service.create(context, {"company": "Nova", "role": "Dev", **values})


def test_crud_duplicates_version_and_isolation(accounts, service):
    row = make(service, accounts.a)
    with pytest.raises(ResourceUnavailable):
        service.get(accounts.b, row["id"])
    with pytest.raises(DuplicateConfirmation):
        make(service, accounts.a, company="  NOVA ")
    second = service.create(accounts.a, {"company": "nova", "role": "Dev"}, confirm_duplicate=True)
    assert second["id"] != row["id"]
    new = service.update(
        accounts.a, row["id"], row["version"], {"notes": "texto"}, confirm_duplicate=True
    )
    with pytest.raises(VersionConflict):
        service.update(accounts.a, row["id"], row["version"], {"notes": "perdido"})
    service.delete(accounts.a, row["id"], new["version"], confirmed=True)
    with pytest.raises(ResourceUnavailable):
        service.get(accounts.a, row["id"])


@pytest.mark.parametrize(
    "data",
    [
        {"company": ""},
        {"owner_id": "x"},
        {"version": 2},
        {"vacancy_url": "javascript:alert(1)"},
        {"notes": "x" * 5001},
        {"application_date": "9999-01-01"},
        {"level": "invalid"},
        {"company": 5},
    ],
)
def test_invalid(accounts, service, data):
    with pytest.raises(InvalidInput):
        make(service, accounts.a, **data)


def test_status_atomic_history_no_invented_milestones(accounts, service):
    row = make(service, accounts.a)
    row = service.change_status(accounts.a, row["id"], row["version"], "Oferta")
    assert row["had_offer"] and row["had_response"] and not row["had_test"]
    row = service.change_status(accounts.a, row["id"], row["version"], "Contratado")
    assert row["had_offer"] and not row["had_hr"]
    events = service.timeline(accounts.a, row["id"])
    assert len(events) == 2 and events[1]["new_status"] == "Contratado"
    with pytest.raises(ResourceUnavailable):
        service.timeline(accounts.b, row["id"])


def test_rollback_event_failure(accounts, service, monkeypatch):
    row = make(service, accounts.a)

    def fail(session, flush_context, instances):
        if any(isinstance(obj, ApplicationEvent) for obj in session.new):
            raise RuntimeError("synthetic event failure")

    from sqlalchemy.orm import Session

    sa.event.listen(Session, "before_flush", fail)
    try:
        with pytest.raises(RuntimeError):
            service.change_status(accounts.a, row["id"], row["version"], "Teste")
    finally:
        sa.event.remove(Session, "before_flush", fail)
    assert service.get(accounts.a, row["id"])["status"] == "Candidatado"
    assert service.timeline(accounts.a, row["id"]) == []


def test_search_literal_archive_pagination(accounts, service):
    row = make(service, accounts.a, company="100% real")
    make(service, accounts.b, company="100% real")
    assert service.list(accounts.a, search="100%")["total"] == 1
    assert service.list(accounts.a, search="100%", statuses=["Oferta"])["total"] == 0
    assert service.list(accounts.a, page=999)["page"] == 1
    row = service.archive(accounts.a, row["id"], row["version"])
    assert service.list(accounts.a, search="100%")["total"] == 0
    service.archive(accounts.a, row["id"], row["version"], False)
    assert service.list(accounts.a, search="100%")["total"] == 1


def test_concurrent_version(accounts, service):
    row = make(service, accounts.a)

    def edit(text):
        try:
            service.update(accounts.a, row["id"], row["version"], {"notes": text})
            return "ok"
        except VersionConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(edit, ["a", "b"])) == ["conflict", "ok"]


@pytest.mark.parametrize("value", ["=1", " +1", "\t@SUM(1)", "\rtext", "-cmd", "\x1b=1", " \ttext"])
def test_csv_formula_contract(value):
    assert csv_text(value) == "'" + value


def test_controller_csrf_errors_and_crud(web):
    app, auth, provider = web
    client = app.test_client()
    assert client.get("/api/applications", base_url=CLIENT_BASE).status_code == 401
    login(client)
    csrf = client.get("/auth/status", base_url=CLIENT_BASE).json["csrf"]
    assert client.post("/api/applications", base_url=CLIENT_BASE, json={}).status_code == 403
    headers = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
    response = client.post(
        "/api/applications",
        base_url=CLIENT_BASE,
        headers=headers,
        json={"data": {"company": "Synthetic", "role": "Dev"}},
    )
    assert response.status_code == 201
    row = response.json
    response = client.patch(
        "/api/applications/" + row["id"],
        base_url=CLIENT_BASE,
        headers=headers,
        json={"version": row["version"], "data": {"owner_id": "forbidden"}},
    )
    assert response.status_code == 400
    assert client.get("/api/applications", base_url=CLIENT_BASE).json["total"] == 1


def test_salary_partial_update_and_mass_assignment(accounts, service):
    row = make(service, accounts.a, salary_min="100.00", currency="BRL", salary_period="mês")
    row = service.update(accounts.a, row["id"], row["version"], {"salary_max": "200.50"})
    assert str(row["salary_max"]) == "200.50"
    with pytest.raises(InvalidInput):
        service.update(accounts.a, row["id"], row["version"], {"salary_max": "99"})
    with pytest.raises(InvalidInput):
        service.update(accounts.a, row["id"], row["version"], {"had_offer": True})


def test_explicit_correction_preserves_status_and_records_event(accounts, service):
    row = make(service, accounts.a)
    row = service.correct_milestones(accounts.a, row["id"], row["version"], {"had_test": True})
    assert row["had_test"] and row["status"] == "Candidatado"
    assert service.timeline(accounts.a, row["id"])[0]["event_type"] == "milestone_correction"
