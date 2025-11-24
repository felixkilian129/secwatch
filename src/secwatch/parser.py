# Creator: Felix
"""Log parsing helpers."""

from __future__ import annotations

import datetime as dt
import logging
import re
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

_COMMON_LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+) (?P<ident>\S+) (?P<authuser>\S+) "
    r"\[(?P<timestamp>[^\]]+)\] "
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)

_TIME_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S %Z",
]


def _parse_int(value: str) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_timestamp(value: str) -> Optional[dt.datetime]:
    """Parse Apache/Nginx timestamp strings into timezone-aware datetime."""
    for fmt in _TIME_FORMATS:
        try:
            return dt.datetime.strptime(value, fmt)
        except ValueError:
            continue
    logger.debug("Failed to parse timestamp: %s", value)
    return None


class AccessLogParser:
    """Parse web server access logs into structured dictionaries."""

    def parse(self, line: str) -> Optional[Dict[str, Any]]:
        match = _COMMON_LOG_PATTERN.match(line)
        if not match:
            logger.debug("Unrecognized log line: %s", line)
            return None

        data = match.groupdict()
        timestamp = parse_timestamp(data["timestamp"])
        status = _parse_int(data["status"])
        size = _parse_int(data["size"]) if data["size"] != "-" else None

        return {
            "ip": data.get("ip"),
            "ident": data.get("ident"),
            "authuser": data.get("authuser"),
            "timestamp": timestamp,
            "request": data.get("request"),
            "status": status,
            "size": size,
            "referrer": data.get("referrer"),
            "user_agent": data.get("user_agent"),
            "raw": line,
        }
