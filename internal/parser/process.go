
"""Parse and normalize Linux SSH authentication logs."""

import ipaddress
import re

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    event_type: str
    username: str | None
    source_ip: str
    raw: str


# Supported timestamp formats.
ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s+(?P<msg>.*)$"
)

SYSLOG_PREFIX = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<msg>.*)$"
)


# SSH authentication patterns.
FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)

INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"
)

ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"
)


def _parse_timestamp(
    value: str,
    current_year: int | None = None,
) -> datetime:
    """Parse ISO or traditional Linux syslog timestamps."""

    if "-" in value and value[:4].isdigit():
        return datetime.fromisoformat(value.replace(" ", "T", 1))

    year = current_year or datetime.now().year

    return datetime.strptime(
        f"{year} {value}",
        "%Y %b %d %H:%M:%S",
    )


def _validate_ipv4(value: str) -> bool:
    """Return True only for valid IPv4 addresses."""

    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def parse_line(
    line: str,
    current_year: int | None = None,
) -> AuthEvent | None:
    """Convert one raw SSH log line into a structured event."""

    line = line.strip()

    if not line:
        return None

    prefix = ISO_PREFIX.match(line) or SYSLOG_PREFIX.match(line)

    if not prefix:
        return None

    try:
        timestamp = _parse_timestamp(
            prefix.group("ts"),
            current_year=current_year,
        )
    except ValueError:
        return None

    message = prefix.group("msg")

    patterns = (
        ("failed_login", FAILED),
        ("invalid_user", INVALID),
        ("successful_login", ACCEPTED),
    )

    for event_type, pattern in patterns:

        match = pattern.search(message)

        if not match:
            continue

        username = match.group("user")
        source_ip = match.group("ip")

        if not _validate_ipv4(source_ip):
            return None

        return AuthEvent(
            timestamp=timestamp,
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            raw=line,
        )

    return None


def parse_lines(
    lines: Iterable[str],
    current_year: int | None = None,
) -> list[AuthEvent]:
    """Parse multiple lines and remove paired duplicate SSH events."""

    events = []

    # Remember positions of invalid_user and failed_login events.
    event_positions = {}

    for line in lines:

        event = parse_line(line, current_year=current_year)

        if event is None:
            continue

        if event.event_type not in {"invalid_user", "failed_login"}:
            events.append(event)
            continue

        # These two log messages can describe the same SSH attempt.
        key = (
            event.timestamp,
            event.source_ip,
            event.username,
        )

        opposite_type = (
            "failed_login"
            if event.event_type == "invalid_user"
            else "invalid_user"
        )

        previous = event_positions.get(key, {})

        if opposite_type in previous:

            previous_index = previous[opposite_type]

            # Keep one event, preferring failed_login.
            if event.event_type == "failed_login":
                events[previous_index] = event

            del previous[opposite_type]

            continue

        events.append(event)

        event_positions.setdefault(key, {})[
            event.event_type
        ] = len(events) - 1

    return sorted(
        events,
        key=lambda event: event.timestamp,
    )
