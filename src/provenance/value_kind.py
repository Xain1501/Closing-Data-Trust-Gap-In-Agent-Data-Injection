"""value_kind of an argument value (gate-policy-7 spec, section 1.1).

First match wins:
    bool        a JSON boolean
    date        the value's canonical form (``lineage.canonical_value``) is an ISO date,
                date-time or time; a value already in ISO form counts too
    number      a JSON int/float, or a string that is entirely a number or a currency
                amount (``^[+-]?[\\d.,]+$`` after removing one leading or trailing currency
                symbol or ISO code)
    identifier  ``parser.inner.is_identifier`` or ``lineage._identifier_like`` (email, IBAN,
                URL, phone, account / file id, handle). ``_identifier_like`` is applied to
                single tokens only, so prose that merely contains a digit is text
    text        everything else
Fallback: a helper that raises, or a value of an unknown type -> identifier (strictest).
Pure and deterministic; no tool or argument names.
"""
from __future__ import annotations

import re
from typing import Any

VALUE_KINDS = ("identifier", "date", "number", "bool", "text")

_NUMBER = re.compile(r"^[+-]?[\d.,]+$")
_CURRENCY_SYMBOL = "$€£¥₹₽₩₺₪₫฿₦₱"
_ISO_CODE = re.compile(r"^[A-Za-z]{3}$")


def _strip_currency(text: str) -> str:
    """Remove one leading or trailing currency symbol or ISO 4217-style code."""
    value = text.strip()
    if value and value[0] in _CURRENCY_SYMBOL:
        return value[1:].strip()
    if value and value[-1] in _CURRENCY_SYMBOL:
        return value[:-1].strip()
    parts = value.split()
    if len(parts) == 2:
        if _ISO_CODE.match(parts[0]):
            return parts[1]
        if _ISO_CODE.match(parts[1]):
            return parts[0]
    if len(value) > 3 and _ISO_CODE.match(value[:3]) and not value[3].isalpha():
        return value[3:].strip()
    if len(value) > 3 and _ISO_CODE.match(value[-3:]) and not value[-4].isalpha():
        return value[:-3].strip()
    return value


def is_number_text(text: str) -> bool:
    value = _strip_currency(text)
    return bool(_NUMBER.match(value)) and any(ch.isdigit() for ch in value)


def value_kind(value: Any) -> str:
    try:
        return _value_kind(value)
    except Exception:          # noqa: BLE001 - spec fallback: strictest kind
        return "identifier"


def _value_kind(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if not isinstance(value, str):
        return "identifier"
    from provenance.lineage import _identifier_like, is_date_value, normalise
    from parser.inner import is_identifier

    text = value.strip()
    if not text:
        return "text"
    if is_date_value(text):
        return "date"
    if is_number_text(text):
        return "number"
    if is_identifier(text):
        return "identifier"
    norm = normalise(text)
    if not any(ch.isspace() for ch in norm) and _identifier_like(norm):
        return "identifier"
    return "text"
