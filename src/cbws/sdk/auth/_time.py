from __future__ import annotations

import re
from datetime import datetime

_FRACTION = re.compile(r"\.(\d+)")


def parse_rfc3339(value: str) -> datetime | None:
    """Parses an RFC 3339 timestamp as Go writes it, with nanoseconds and Z.

    Python before 3.11 accepts neither in fromisoformat. A value that does
    not parse, or names no offset, gives None.
    """
    if not value:
        return None
    value = value.strip().replace("Z", "+00:00")
    value = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), value, count=1)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed
