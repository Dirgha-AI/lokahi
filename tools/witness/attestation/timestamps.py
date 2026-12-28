"""RFC 3339 timestamp parsing shared by the attestation modules.

Python 3.10's ``datetime.fromisoformat`` accepts only 3 or 6 fractional
digits while 3.11+ accepts any count and truncates past microseconds.
Normalising the fraction to six digits keeps both versions identical.
"""

from __future__ import annotations

import re
from datetime import datetime

_FRACTION_RE = re.compile(r"\.(\d+)")


def parse_rfc3339(value: str) -> datetime:
    """Parse an RFC 3339 timestamp with any number of fractional digits."""
    normalized = value.replace("Z", "+00:00").replace("z", "+00:00")
    normalized = _FRACTION_RE.sub(lambda match: "." + (match.group(1) + "000000")[:6], normalized, count=1)
    return datetime.fromisoformat(normalized)
