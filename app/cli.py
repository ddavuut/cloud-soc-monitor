"""Run the detector on a CSV file and print alerts.

Usage:
    python -m app.cli samples/brute_force.csv
"""

import sys

from app.detector import detect, load_csv


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m app.cli <events.csv>")
        return 2

    events = load_csv(argv[1])
    alerts = detect(events)
    print(f"Read {len(events)} events, {len(alerts)} alert(s).")

    for alert in alerts:
        print()
        print(alert.summary())
        for e in alert.failures:
            print(f"    {e.time:%H:%M:%S}  4625 failed logon")
        if alert.success_after:
            print(f"    {alert.success_after.time:%H:%M:%S}  4624 SUCCESSFUL logon")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
