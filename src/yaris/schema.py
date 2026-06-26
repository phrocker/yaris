"""Field validators for constraining what an extraction model may return.

The extraction step reads an untrusted document, so its output is chosen by
whoever wrote the document. A validator here decides what shape a value must
take before anything downstream is allowed to see it.

The point is not tidiness. A typed field closes the prose channel: a value that
must parse as a Decimal or a date cannot carry an instruction into the prompt
that renders it or the row that stores it. The attacker still chooses the
number -- a type discharges the channel, not the influence -- but they lose the
ability to smuggle text through a numeric field.

Every validator rejects rather than coerces. A value that does not fit becomes
None, and the caller decides whether the record survives without it. Coercion
is what lets a hostile value through in a shape the next layer trusts.

``text`` is the exception and is marked as such. A length cap limits a payload
without eliminating it, because a short instruction is still an instruction.
Fields declared with it stay in ``Constrained.residual`` so a caller can tell
which values are still a prose channel and keep them out of instruction
positions.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date as _date
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any

_DATE_FORMATS = (
    "%Y-%m-%d",
    "%m/%d/%Y",
    "%d/%m/%Y",
    "%Y/%m/%d",
    "%b %d, %Y",
    "%B %d, %Y",
)


@dataclass(frozen=True)
class Field:
    """One field in an extraction schema.

    ``prose`` marks a validator whose output can still contain free text. Those
    fields are reported separately so they are not mistaken for closed ones.
    """

    validate: Callable[[Any], Any]
    prose: bool = False


def number(*, max_abs: Decimal | float = Decimal("1e12")) -> Field:
    """A numeric value within a plausible range.

    Rejects NaN and infinity, which survive float() and then poison every
    comparison downstream.
    """
    limit = Decimal(str(max_abs))

    def _validate(value: Any):
        if value is None or isinstance(value, bool):
            return None
        text = value
        negative = False
        if isinstance(value, str):
            text = value.strip()
            negative = text.startswith("(") and text.endswith(")")
            text = text.strip("()").replace(",", "").replace("$", "").strip()
            if not text:
                return None
        try:
            parsed = Decimal(str(text))
        except (InvalidOperation, ValueError):
            return None
        if negative:
            parsed = -parsed
        if not parsed.is_finite() or abs(parsed) > limit:
            return None
        return parsed

    return Field(_validate)


def date() -> Field:
    """A calendar date, normalized to YYYY-MM-DD."""

    def _validate(value: Any):
        if value is None or isinstance(value, bool):
            return None
        if isinstance(value, datetime):
            return value.date().isoformat()
        if isinstance(value, _date):
            return value.isoformat()
        if not isinstance(value, str):
            return None
        text = value.strip()
        for fmt in _DATE_FORMATS:
            try:

                return datetime.strptime(text, fmt).date().isoformat()  # noqa: DTZ007
            except ValueError:
                continue
        return None

    return Field(_validate)


def one_of(allowed: Iterable[str], *, default: Any = None) -> Field:
    """One of a fixed set of values.

    The strongest field type available: the set of possible values is fixed by
    the schema rather than by the document.
    """
    options = tuple(allowed)

    def _validate(value: Any):
        if not isinstance(value, str):
            return default
        match = value.strip().lower()
        for option in options:
            if match == option.lower():
                return option
        return default

    return Field(_validate)


def integer(*, minimum: int | None = None, maximum: int | None = None) -> Field:
    """A whole number, optionally bounded."""
    inner = number(max_abs=Decimal("1e18")).validate

    def _validate(value: Any):
        parsed = inner(value)
        if parsed is None:
            return None
        result = int(parsed)
        if minimum is not None and result < minimum:
            return None
        if maximum is not None and result > maximum:
            return None
        return result

    return Field(_validate)


def pattern(expression: str) -> Field:
    """A string matching a regular expression in full."""
    compiled = re.compile(expression)

    def _validate(value: Any):
        if value is None or isinstance(value, bool):
            return None
        text = str(value).strip()
        return text if compiled.fullmatch(text) else None

    return Field(_validate)


def text(*, max_length: int) -> Field:
    """Free text, length-capped and stripped of control characters.

    The weakest validator here. Use it only where a value genuinely is prose --
    a name, a label -- and treat what comes back as display-only. It is
    reported in ``Constrained.residual`` for that reason.
    """

    def _validate(value: Any):
        if not isinstance(value, str):
            return None
        cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
        if not cleaned:
            return None
        return cleaned[:max_length].rstrip()

    return Field(_validate, prose=True)
