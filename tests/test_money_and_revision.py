from decimal import Decimal
from uuid import uuid4

import pytest
import sqlalchemy as sa
from conftest import migrate, set_owner
from sqlalchemy.exc import DBAPIError
from test_foundation import application, user

from careertrack.domain import LEVELS
from careertrack.models import Application
from careertrack.money import validate_salary


@pytest.mark.parametrize(
    "values",
    [
        {"minimum": "-0.01", "currency": "BRL", "period": "mês"},
        {"minimum": "NaN", "currency": "BRL", "period": "mês"},
        {"minimum": "Infinity", "currency": "BRL", "period": "mês"},
        {"maximum": "-Infinity", "currency": "BRL", "period": "mês"},
        {"minimum": "2", "maximum": "1", "currency": "USD", "period": "ano"},
        {"minimum": "1", "period": "mês"},
        {"minimum": "1", "currency": "BRL"},
        {"minimum": "1", "currency": "ZZZ", "period": "mês"},
        {"minimum": "1", "currency": "usd", "period": "mês"},
        {"minimum": "1.235", "currency": "BRL", "period": "mês"},
        {"minimum": "1000000000000.00", "currency": "BRL", "period": "mês"},
        {"minimum": 1.1, "currency": "BRL", "period": "mês"},
        {"minimum": True, "currency": "BRL", "period": "mês"},
    ],
)
def test_m01_invalid_salary_service(values):
    with pytest.raises(ValueError):
        validate_salary(**values)


@pytest.mark.parametrize(
    "values,expected",
    [
        ({}, (None, None, None, None)),
        (
            {"minimum": "123.45", "currency": "BRL", "period": "mês"},
            (Decimal("123.45"), None, "BRL", "mês"),
        ),
        (
            {"maximum": "100.00", "currency": "JPY", "period": "ano"},
            (None, Decimal("100.00"), "JPY", "ano"),
        ),
        (
            {"minimum": "1.2300", "currency": "USD", "period": "hora"},
            (Decimal("1.23"), None, "USD", "hora"),
        ),
        (
            {"minimum": "0", "maximum": "999999999999.99", "currency": "EUR", "period": "mês"},
            (Decimal("0.00"), Decimal("999999999999.99"), "EUR", "mês"),
        ),
    ],
)
def test_m02_valid_salary_service(values, expected):
    assert validate_salary(**values) == expected


@pytest.mark.parametrize(
    "field,value",
    [
        ("salary_min", Decimal("-0.01")),
        ("salary_min", Decimal("NaN")),
        ("salary_min", Decimal("Infinity")),
        ("salary_max", Decimal("-Infinity")),
        ("salary_min", Decimal("1.235")),
        ("salary_max", Decimal("1000000000000.00")),
        ("currency", "ZZZ"),
        ("currency", "usd"),
    ],
)
def test_m03_raw_db_rejects_invalid(session, field, value):
    owner = user(session)
    values = dict(
        id=uuid4(),
        owner_id=owner,
        company="Demo",
        role="Demo",
        application_date="2026-01-01",
        salary_min=Decimal("1.00"),
        currency="BRL",
        salary_period="mês",
    )
    values[field] = value
    with pytest.raises(DBAPIError):
        session.execute(sa.insert(Application.__table__).values(**values))
        session.commit()
    session.rollback()


@pytest.mark.parametrize(
    "values",
    [
        {"salary_min": Decimal("123.45")},
        {"salary_max": Decimal("999999999999.99")},
        {"salary_min": Decimal("0.00"), "salary_max": Decimal("0.01")},
    ],
)
def test_m04_valid_db_range(session, values):
    owner = user(session)
    row = application(owner, currency="BRL", salary_period="mês", **values)
    session.add(row)
    session.commit()
    session.refresh(row)
    for field, value in values.items():
        assert getattr(row, field) == value


@pytest.mark.parametrize("level", list(LEVELS) + [None])
def test_m05_expanded_levels_and_null(session, level):
    owner = user(session)
    row = application(owner, level=level)
    session.add(row)
    session.commit()
    session.refresh(row)
    assert row.level == level


def test_m06_0001_preserved_and_upgrade_refuses_bad_old_data(postgres, session):
    # Validate migration failure rather than modifying invalid old data silently.
    migrate(postgres.migration_url, "0001_foundation", downgrade=True)
    owner = uuid4()
    set_owner(session, owner)
    with postgres.runtime.begin() as c:
        c.execute(sa.text("INSERT INTO careertrack.app_users(id) VALUES (:id)"), {"id": owner})
        c.execute(
            sa.text(
                "INSERT INTO careertrack.applications(id,owner_id,company,role,application_d"
                "ate,salary_min,currency,salary_period) VALUES "
                "(:id,:owner,'Demo','Demo','2026-01-01','NaN','BRL','mês')"
            ),
            {"id": uuid4(), "owner": owner},
        )
    try:
        with pytest.raises(DBAPIError):
            migrate(postgres.migration_url)
        with postgres.migrator.connect() as c:
            assert (
                c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0001_foundation"
            )
            assert (
                c.execute(
                    sa.text("SELECT salary_min::text FROM careertrack.applications")
                ).scalar_one()
                == "NaN"
            )
    finally:
        with postgres.migrator.begin() as c:
            c.execute(sa.text("DELETE FROM careertrack.app_users"))
        migrate(postgres.migration_url)
        from careertrack.roles import grant_roles

        with postgres.migrator.begin() as c:
            grant_roles(c)


def test_m07_unsafe_downgrade_refused(postgres, session):
    owner = user(session)
    session.add(application(owner, level="Sênior"))
    session.commit()
    with pytest.raises(RuntimeError, match="Downgrade requer revisão"):
        migrate(postgres.migration_url, "0001_foundation", downgrade=True)
    with postgres.migrator.connect() as c:
        assert (
            c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0006_privacy_ledger"
        )
