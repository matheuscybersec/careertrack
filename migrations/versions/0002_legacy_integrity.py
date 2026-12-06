"""Expand levels, reject unsafe salary values, store import fingerprints. No record import."""

import sqlalchemy as sa
from alembic import op

revision = "0002_legacy_integrity"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint(
        op.f("ck_applications_level_domain"), "applications", schema="careertrack", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_applications_level_domain"),
        "applications",
        "level IN ('Estágio', 'Trainee', 'Assistente', 'Júnior', 'Pleno', 'Sênior', "
        "'Especialista', 'Coordenação', 'Gerência', 'N1', 'N2', 'N3', 'Outro')",
        schema="careertrack",
    )
    op.create_check_constraint(
        op.f("ck_applications_currency_domain"),
        "applications",
        "currency IN ('AED', 'AFN', 'ALL', 'AMD', 'AOA', 'ARS', 'AUD', 'AWG', 'AZN',"
        " 'BAM', 'BBD', 'BDT', 'BHD', 'BIF', 'BMD', 'BND', 'BOB', 'BOV', 'BRL', "
        "'BSD', 'BTN', 'BWP', 'BYN', 'BZD', 'CAD', 'CDF', 'CHE', 'CHF', 'CHW', "
        "'CLF', 'CLP', 'CNY', 'COP', 'COU', 'CRC', 'CUP', 'CVE', 'CZK', 'DJF', "
        "'DKK', 'DOP', 'DZD', 'EGP', 'ERN', 'ETB', 'EUR', 'FJD', 'FKP', 'GBP', "
        "'GEL', 'GHS', 'GIP', 'GMD', 'GNF', 'GTQ', 'GYD', 'HKD', 'HNL', 'HTG', "
        "'HUF', 'IDR', 'ILS', 'INR', 'IQD', 'IRR', 'ISK', 'JMD', 'JOD', 'JPY', "
        "'KES', 'KGS', 'KHR', 'KMF', 'KPW', 'KRW', 'KWD', 'KYD', 'KZT', 'LAK', "
        "'LBP', 'LKR', 'LRD', 'LSL', 'LYD', 'MAD', 'MDL', 'MGA', 'MKD', 'MMK', "
        "'MNT', 'MOP', 'MRU', 'MUR', 'MVR', 'MWK', 'MXN', 'MXV', 'MYR', 'MZN', "
        "'NAD', 'NGN', 'NIO', 'NOK', 'NPR', 'NZD', 'OMR', 'PAB', 'PEN', 'PGK', "
        "'PHP', 'PKR', 'PLN', 'PYG', 'QAR', 'RON', 'RSD', 'RUB', 'RWF', 'SAR', "
        "'SBD', 'SCR', 'SDG', 'SEK', 'SGD', 'SHP', 'SLE', 'SOS', 'SRD', 'SSP', "
        "'STN', 'SVC', 'SYP', 'SZL', 'THB', 'TJS', 'TMT', 'TND', 'TOP', 'TRY', "
        "'TTD', 'TWD', 'TZS', 'UAH', 'UGX', 'USD', 'USN', 'UYI', 'UYU', 'UYW', "
        "'UZS', 'VED', 'VES', 'VND', 'VUV', 'WST', 'XAD', 'XAF', 'XAG', 'XAU', "
        "'XBA', 'XBB', 'XBC', 'XBD', 'XCD', 'XCG', 'XDR', 'XOF', 'XPD', 'XPF', "
        "'XPT', 'XSU', 'XTS', 'XUA', 'XXX', 'YER', 'ZAR', 'ZMW', 'ZWG')",
        schema="careertrack",
    )
    op.alter_column(
        "applications",
        "salary_min",
        type_=sa.Numeric(),
        existing_type=sa.Numeric(14, 2),
        schema="careertrack",
    )
    op.alter_column(
        "applications",
        "salary_max",
        type_=sa.Numeric(),
        existing_type=sa.Numeric(14, 2),
        schema="careertrack",
    )
    op.create_check_constraint(
        op.f("ck_applications_salary_storage"),
        "applications",
        "(salary_min IS NULL OR (salary_min NOT IN ('NaN'::numeric, "
        "'Infinity'::numeric, '-Infinity'::numeric) AND salary_min <= "
        "999999999999.99 AND scale(salary_min) <= 2)) AND (salary_max IS NULL OR "
        "(salary_max NOT IN ('NaN'::numeric, 'Infinity'::numeric, "
        "'-Infinity'::numeric) AND salary_max <= 999999999999.99 AND "
        "scale(salary_max) <= 2))",
        schema="careertrack",
    )
    op.add_column(
        "applications",
        sa.Column("legacy_source_fingerprint", sa.String(64), nullable=True),
        schema="careertrack",
    )
    op.add_column(
        "applications",
        sa.Column("legacy_target_fingerprint", sa.String(64), nullable=True),
        schema="careertrack",
    )
    op.create_check_constraint(
        op.f("ck_applications_legacy_fingerprints"),
        "applications",
        "(legacy_source_fingerprint IS NULL AND legacy_target_fingerprint IS NULL) "
        "OR (legacy_source_fingerprint ~ '^[0-9a-f]{64}$' AND "
        "legacy_target_fingerprint ~ '^[0-9a-f]{64}$' AND legacy_source_fingerprint "
        "IS NOT NULL AND legacy_target_fingerprint IS NOT NULL AND legacy_id IS NOT "
        "NULL AND legacy_source IS NOT NULL)",
        schema="careertrack",
    )


def downgrade():
    connection = op.get_bind()
    if connection.execute(
        sa.text(
            "SELECT EXISTS(SELECT 1 FROM careertrack.applications "
            "WHERE level NOT IN ('Estágio','Júnior','N1','Outro') OR "
            "legacy_source_fingerprint IS NOT NULL)"
        )
    ).scalar_one():
        raise RuntimeError("Downgrade requer revisão e recuperação controlada dos dados.")
    for name in ("legacy_fingerprints", "salary_storage", "currency_domain", "level_domain"):
        op.drop_constraint(
            op.f("ck_applications_" + name), "applications", schema="careertrack", type_="check"
        )
    for column in ("legacy_source_fingerprint", "legacy_target_fingerprint"):
        op.drop_column("applications", column, schema="careertrack")
    for column in ("salary_min", "salary_max"):
        op.alter_column(
            "applications",
            column,
            type_=sa.Numeric(14, 2),
            existing_type=sa.Numeric(),
            schema="careertrack",
        )
    op.create_check_constraint(
        op.f("ck_applications_level_domain"),
        "applications",
        "level IN ('Estágio', 'Júnior', 'N1', 'Outro')",
        schema="careertrack",
    )
