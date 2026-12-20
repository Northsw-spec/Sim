"""Protocol-neutral conversion for validated typed duration values."""
from __future__ import annotations

from decimal import Decimal
import re

from .domain import DocumentError

_UNITS = {
    "ns": Decimal("0.000000001"),
    "us": Decimal("0.000001"),
    "ms": Decimal("0.001"),
    "s": Decimal(1),
    "min": Decimal(60),
    "h": Decimal(3600),
}
_DURATION = re.compile(r"(\d+(?:\.\d+)?)(ns|us|ms|s|min|h)\Z")


def duration_seconds(value: str) -> Decimal:
    """Return exact base-10 seconds for a canonical duration literal.

    Document validation remains authoritative for the public duration grammar.
    This helper independently rejects malformed values before adapter timing
    comparisons and has no dependency on a concrete protocol adapter.
    """
    if type(value) is not str:
        raise DocumentError("INVALID_DURATION", "duration must be a string")
    match = _DURATION.fullmatch(value)
    if match is None:
        raise DocumentError("INVALID_DURATION", "invalid typed duration")
    return Decimal(match.group(1)) * _UNITS[match.group(2)]
