
"""SSH authentication threat detection engine."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from .parser import AuthEvent


def _build_alert(
    rule_id: str,
    title: str,
    source_ip: str,
    matched_events: list[AuthEvent],
    window_minutes: int,
    successful_login: AuthEvent | None,
) -> dict[str, Any]:
    """Create a consistent alert dictionary."""

    usernames = sorted({
        event.username
        for event in matched_events
        if event.username is not None
    })

    successful_login_detected = successful_login is not None

    severity = (
        "HIGH" if successful_login_detected else "MEDIUM"
    )

    evidence = {
        "failed_attempts": len(matched_events),
        "targeted_usernames": usernames,
        "first_seen": matched_events[0].timestamp.isoformat(),
        "last_seen": matched_events[-1].timestamp.isoformat(),
        "successful_login": (
            {
                "username": successful_login.username,
                "timestamp": successful_login.timestamp.isoformat(),
            }
            if successful_login_detected
            else None
        ),
    }

    recommendation = (
        "Investigate the successful login immediately, "
        "verify account ownership, and review the source IP."
        if successful_login_detected
        else
        "Review the source IP, investigate repeated failures, "
        "and consider temporary blocking if activity continues."
    )

    return {
        "alert_id": str(uuid4()),
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "source_ip": source_ip,
        "failed_attempts": len(matched_events),
        "window_minutes": window_minutes,
        "first_seen": matched_events[0].timestamp.isoformat(),
        "last_seen": matched_events[-1].timestamp.isoformat(),
        "successful_login_after_failures": successful_login_detected,
        "usernames": usernames,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _find_success_after(
    source_ip: str,
    matched_events: list[AuthEvent],
    successes_by_ip: dict[str, list[AuthEvent]],
    window: timedelta,
) -> AuthEvent | None:
    """Find a successful login following the detected failures."""

    first_time = matched_events[0].timestamp
    last_time = matched_events[-1].timestamp

    matching_successes = [
        success
        for success in successes_by_ip.get(source_ip, [])
        if first_time <= success.timestamp <= last_time + window
    ]

    if not matching_successes:
        return None

    return min(
        matching_successes,
        key=lambda event: event.timestamp,
    )


def detect_brute_force(
    events: list[AuthEvent],
    threshold: int = 5,
    window_minutes: int = 10,
) -> list[dict[str, Any]]:
    """Detect repeated failed SSH logins against the same username."""

    if threshold < 2:
        raise ValueError("threshold must be at least 2")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    failures_by_ip = defaultdict(list)
    successes_by_ip = defaultdict(list)

    for event in events:
        if event.event_type in {"failed_login", "invalid_user"}:
            failures_by_ip[event.source_ip].append(event)

        elif event.event_type == "successful_login":
            successes_by_ip[event.source_ip].append(event)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for source_ip, failures in failures_by_ip.items():
        failures.sort(key=lambda event: event.timestamp)

        failures_by_user = defaultdict(list)

        for event in failures:
            if event.username is not None:
                failures_by_user[event.username].append(event)

        for username, user_failures in failures_by_user.items():
            for start in range(len(user_failures)):
                end = start

                while (
                    end < len(user_failures)
                    and user_failures[end].timestamp
                    - user_failures[start].timestamp <= window
                ):
                    end += 1

                matched_events = user_failures[start:end]

                if len(matched_events) < threshold:
                    continue

                success_found = _find_success_after(
                    source_ip,
                    matched_events,
                    successes_by_ip,
                    window,
                )

                alerts.append(
                    _build_alert(
                        rule_id="SSH-BRUTE-FORCE-001",
                        title="Repeated SSH authentication failures",
                        source_ip=source_ip,
                        matched_events=matched_events,
                        window_minutes=window_minutes,
                        successful_login=success_found,
                    )
                )

                break

    return alerts


def detect_password_spraying(
    events: list[AuthEvent],
    threshold: int = 5,
    window_minutes: int = 10,
) -> list[dict[str, Any]]:
    """Detect failed SSH attempts against multiple usernames."""

    if threshold < 2:
        raise ValueError("threshold must be at least 2")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    failures_by_ip = defaultdict(list)
    successes_by_ip = defaultdict(list)

    for event in events:
        if event.event_type in {"failed_login", "invalid_user"}:
            failures_by_ip[event.source_ip].append(event)

        elif event.event_type == "successful_login":
            successes_by_ip[event.source_ip].append(event)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for source_ip, failures in failures_by_ip.items():
        failures.sort(key=lambda event: event.timestamp)

        for start in range(len(failures)):
            end = start

            while (
                end < len(failures)
                and failures[end].timestamp
                - failures[start].timestamp <= window
            ):
                end += 1

            matched_events = failures[start:end]

            username_counts = defaultdict(int)

            for event in matched_events:
                if event.username:
                    username_counts[event.username] += 1

            if len(username_counts) < threshold:
                continue

            if not all(count == 1 for count in username_counts.values()):
                continue

            success_found = _find_success_after(
                source_ip,
                matched_events,
                successes_by_ip,
                window,
            )

            alerts.append(
                _build_alert(
                    rule_id="SSH-PASSWORD-SPRAY-001",
                    title="Possible SSH password spraying activity",
                    source_ip=source_ip,
                    matched_events=matched_events,
                    window_minutes=window_minutes,
                    successful_login=success_found,
                )
            )

            break

    return alerts


def detect_all(
    events: list[AuthEvent],
    threshold: int = 5,
    window_minutes: int = 10,
) -> list[dict[str, Any]]:
    """Run all detection rules and return their alerts."""

    alerts = []

    alerts.extend(
        detect_brute_force(events, threshold, window_minutes)
    )

    alerts.extend(
        detect_password_spraying(events, threshold, window_minutes)
    )

    return sorted(
        alerts,
        key=lambda alert: (
            alert["source_ip"],
            alert["rule_id"],
        ),
    )

