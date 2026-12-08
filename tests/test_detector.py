from datetime import datetime, timedelta
from pathlib import Path

from app.detector import FAILED_LOGON, SUCCESS_LOGON, Event, detect, load_csv

SAMPLES = Path(__file__).parent.parent / "samples"
T0 = datetime(2026, 12, 8, 14, 0, 0)


def fail(minute: float, user: str = "lab-user", host: str = "WS-LAB01") -> Event:
    return Event(T0 + timedelta(minutes=minute), host, user, FAILED_LOGON)


def ok(minute: float, user: str = "lab-user", host: str = "WS-LAB01") -> Event:
    return Event(T0 + timedelta(minutes=minute), host, user, SUCCESS_LOGON)


def test_five_failures_in_five_minutes_open_one_alert():
    alerts = detect([fail(m) for m in range(5)])
    assert len(alerts) == 1
    assert len(alerts[0].failures) == 5
    assert alerts[0].severity == "medium"


def test_four_failures_do_not_alert():
    assert detect([fail(m) for m in range(4)]) == []


def test_five_failures_spread_over_an_hour_do_not_alert():
    assert detect([fail(m) for m in (0, 15, 30, 45, 60)]) == []


def test_success_after_failures_raises_severity():
    alerts = detect([fail(m) for m in range(5)] + [ok(6)])
    assert alerts[0].severity == "high"
    assert alerts[0].success_after.time == T0 + timedelta(minutes=6)


def test_success_long_after_is_not_linked():
    alerts = detect([fail(m) for m in range(5)] + [ok(60)])
    assert alerts[0].success_after is None


def test_ongoing_burst_stays_one_alert():
    # 12 failures, one every 30 seconds: still a single attack.
    alerts = detect([fail(m * 0.5) for m in range(12)])
    assert len(alerts) == 1
    assert len(alerts[0].failures) == 12


def test_separate_bursts_open_separate_alerts():
    first = [fail(m) for m in range(5)]
    second = [fail(60 + m) for m in range(5)]
    assert len(detect(first + second)) == 2


def test_accounts_are_tracked_separately():
    events = [fail(m, user="alice") for m in range(3)] + [fail(m, user="bob") for m in range(3)]
    assert detect(events) == []


def test_duplicate_events_are_ignored():
    events = [fail(m) for m in range(5)]
    alerts = detect(events + events)
    assert len(alerts) == 1
    assert len(alerts[0].failures) == 5


def test_input_order_does_not_matter():
    events = [fail(m) for m in range(5)]
    assert len(detect(list(reversed(events)))) == 1


def test_sample_brute_force_csv_alerts():
    alerts = detect(load_csv(SAMPLES / "brute_force.csv"))
    assert len(alerts) == 1
    assert alerts[0].user == "lab-user"
    assert alerts[0].severity == "high"


def test_sample_spread_out_csv_does_not_alert():
    assert detect(load_csv(SAMPLES / "spread_out.csv")) == []
