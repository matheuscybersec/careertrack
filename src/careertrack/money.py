"""Salary validation without rounding away invalid precision or requiring currency tables."""

from decimal import Decimal, InvalidOperation

import pycountry

CURRENCY_CODES = tuple(sorted(item.alpha_3 for item in pycountry.currencies))
MAX_SALARY = Decimal("999999999999.99")


def validate_salary(minimum=None, maximum=None, currency=None, period=None):
    if minimum is None and maximum is None:
        if currency is not None or period is not None:
            raise ValueError("salary_metadata")
        return None, None, None, None
    if currency not in CURRENCY_CODES or period not in ("hora", "mês", "ano"):
        raise ValueError("salary_metadata")
    values = []
    for value in (minimum, maximum):
        if value is None:
            values.append(None)
            continue
        if isinstance(value, (float, bool)):
            raise ValueError("salary_type")
        try:
            parsed = Decimal(value)
            if not parsed.is_finite() or not 0 <= parsed <= MAX_SALARY:
                raise ValueError("salary_range")
            canonical = parsed.quantize(Decimal("0.01"))
            if canonical != parsed:
                raise ValueError("salary_precision")
        except (InvalidOperation, TypeError):
            raise ValueError("salary_invalid") from None
        values.append(canonical)
    if all(v is not None for v in values) and values[0] > values[1]:
        raise ValueError("salary_order")
    return *values, currency, period
