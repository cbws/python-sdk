from __future__ import annotations

import re
from datetime import datetime

_FRACTION = re.compile(r"\.(\d+)")
_UTC = re.compile(r"[Zz]$")


def parse_rfc3339(value: str) -> datetime | None:
    """Parses an RFC 3339 timestamp as Go writes it, with nanoseconds and Z.

    Python before 3.11 accepts neither in fromisoformat. RFC 3339 allows Z
    in either case. A value that does not parse, or names no offset, gives
    None.
    """
    if not value:
        return None
    value = _UTC.sub("+00:00", value.strip())
    value = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), value, count=1)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed
