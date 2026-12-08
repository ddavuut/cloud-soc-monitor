"""Brute-force logon detection for Windows Security events.

Windows event IDs used:
    4625 = failed logon
    4624 = successful logon

Rule: if the same account on the same host has >= FAILURE_THRESHOLD failed
logons within WINDOW, open ONE alert. Failures that keep coming in the same
burst are attached to that alert instead of opening new ones. If a successful
logon for the same account follows within SUCCESS_LOOKAHEAD of the last
failure, the alert is marked as more severe (the password may have been
guessed).

This module has no dependencies on the web framework or the database, so the
rule can be tested on its own.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

FAILED_LOGON = 4625
SUCCESS_LOGON = 4624

FAILURE_THRESHOLD = 5
WINDOW = timedelta(minutes=5)
SUCCESS_LOOKAHEAD = timedelta(minutes=10)


@dataclass(frozen=True, order=True)
class Event:
    time: datetime
    host: str
    user: str
    event_id: int

    @property
    def key(self) -> tuple[datetime, str, str, int]:
        """Unique identity of an event, used to ignore duplicates."""
        return (self.time, self.host.lower(), self.user.lower(), self.event_id)


@dataclass
class Alert:
    host: str
    user: str
    failures: list[Event] = field(default_factory=list)
    success_after: Event | None = None

    @property
    def first_seen(self) -> datetime:
        return self.failures[0].time

    @property
    def last_seen(self) -> datetime:
        return self.failures[-1].time

    @property
    def severity(self) -> str:
        return "high" if self.success_after else "medium"

    def summary(self) -> str:
        line = (
            f"[{self.severity.upper()}] {self.user}@{self.host} | "
            f"{self.first_seen:%H:%M:%S}-{self.last_seen:%H:%M:%S} | "
            f"{len(self.failures)} failed logons"
        )
        if self.success_after:
            line += f" | successful logon at {self.success_after.time:%H:%M:%S}"
        return line


def dedupe(events: Iterable[Event]) -> list[Event]:
    seen: set = set()
    unique: list[Event] = []
    for event in events:
        if event.key not in seen:
            seen.add(event.key)
            unique.append(event)
    return unique


def detect(events: Iterable[Event]) -> list[Alert]:
    """Run the brute-force rule over a batch of events."""
    by_account: dict[tuple[str, str], list[Event]] = {}
    for event in sorted(dedupe(events)):
        account = (event.host.lower(), event.user.lower())
        by_account.setdefault(account, []).append(event)

    alerts: list[Alert] = []
    for account_events in by_account.values():
        alerts.extend(_detect_for_account(account_events))
    return sorted(alerts, key=lambda a: a.first_seen)


def _detect_for_account(events: list[Event]) -> list[Alert]:
    failures = [e for e in events if e.event_id == FAILED_LOGON]
    successes = [e for e in events if e.event_id == SUCCESS_LOGON]

    alerts: list[Alert] = []
    current: Alert | None = None
    start = 0  # left edge of the sliding window over `failures`

    for i, failure in enumerate(failures):
        # Still the same burst: extend the open alert.
        if current and failure.time - current.last_seen <= WINDOW:
            current.failures.append(failure)
            continue
        current = None

        while failure.time - failures[start].time > WINDOW:
            start += 1
        window = failures[start : i + 1]
        if len(window) >= FAILURE_THRESHOLD:
            current = Alert(host=failure.host, user=failure.user, failures=list(window))
            alerts.append(current)

    for alert in alerts:
        alert.success_after = next(
            (
                s
                for s in successes
                if alert.last_seen < s.time <= alert.last_seen + SUCCESS_LOOKAHEAD
            ),
            None,
        )
    return alerts


def load_csv(path: str | Path) -> list[Event]:
    """Read events from a CSV with columns: time,host,user,event_id."""
    with open(path, newline="", encoding="utf-8") as f:
        return [
            Event(
                time=datetime.fromisoformat(row["time"]),
                host=row["host"].strip(),
                user=row["user"].strip(),
                event_id=int(row["event_id"]),
            )
            for row in csv.DictReader(f)
        ]
