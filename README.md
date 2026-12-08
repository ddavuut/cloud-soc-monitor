# Cloud SOC Monitor

Detects brute-force logon attempts in Windows Security logs.

**Rule:** 5 or more failed logons (event 4625) for the same account on the same host within 5 minutes opens one alert. If a successful logon (event 4624) follows within 10 minutes, the alert is raised to `high` because the password may have been guessed.

## Run

```bash
python -m app.cli samples/brute_force.csv   # 1 alert
python -m app.cli samples/spread_out.csv    # 0 alerts
python -m pytest -q                          # 12 tests
```

## Why the two samples give different results

Both files contain 5 failed logons for `lab-user`. In `brute_force.csv` they happen within 4 minutes and are followed by a successful logon, which looks like password guessing. In `spread_out.csv` they are 15 minutes apart, which looks like a user mistyping their password now and then, so no alert is raised.

## Roadmap

- [x] Detection rule + tests
- [ ] FastAPI + PostgreSQL (Docker Compose)
- [ ] Kubernetes (kind, then K3s on a cloud VM)
