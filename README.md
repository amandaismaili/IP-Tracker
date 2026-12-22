# IP-Tracker

A small tool that reads login logs and flags IP addresses that repeatedly fail to log in to the same account in a short period of time, which is the typical pattern of a brute-force password attack.

**Status:** Milestone 1 (log parsing and detection logic) is complete and tested. Storage, an API and integration with another app are planned (see below).

## How it works

An alert is raised when **one IP address fails at least `max_failures` logins for the same username within `window_seconds`** (defaults: 5 failures within 120 seconds).

A few design decisions:

- **Sliding window, not fixed blocks.** For each failed login, the detector looks back over the previous `window_seconds` and counts matching failures. Fixed time blocks (0-120s, 120-240s, ...) can miss a burst that straddles two blocks, for example 3 failures just before a boundary and 3 just after.
- **Grouped by (IP, username), not by IP alone.** Several people can share one IP (a family, a university network), and each making a few typos should not look like an attack. Only repeated failures against the same account count.
- **Only `FAILED` events count.** A `SUCCESS` event never counts toward a burst and never triggers an alert on its own.
- **One alert per (IP, username).** However long an attack lasts, and even if the same pair attacks again later, it produces a single alert (see below for what it contains).
- **Order-independent.** Events are sorted by timestamp before analysis, so the input file does not have to be in chronological order. Bursts that cross midnight are handled.
- **Malformed lines are skipped** instead of crashing the program. The number of skipped lines is printed, so a change in the log format does not silently look like "no attacks".

## The `Alert` object

`find_attackers` returns a list of `Alert` objects (a frozen dataclass), sorted by IP and then username:

| Field | Meaning |
|---|---|
| `ip` | The attacking IP address. |
| `username` | The account that was targeted. |
| `failure_count` | The **largest number of failures seen inside a single window** for this IP and username. It is not the total number of failures over the whole attack: a sustained 10-minute attack reports the biggest window, not every failure. |
| `first_seen` | A `datetime`: when the burst started, meaning the earliest failure in the window that first reached the threshold. It is set once and never moves later, even if the attack continues. |

## Log format

One event per line:

```
2026-12-15 06:05:01 FAILED user=anyasmith ip=203.0.113.10
2026-12-15 06:07:44 SUCCESS user=anyasmith ip=203.0.113.10
```

Format: `YYYY-MM-DD HH:MM:SS STATUS user=<username> ip=<address>` (24-hour clock). Status is `FAILED` or `SUCCESS`.

## Usage

Put your log in `auth.log` in the project root (or change the filename at the bottom of `filtering.py`), then run:

```
python filtering.py
```

It prints the alerts. For example, a log where `anyasmith` fails six times from `203.0.113.10` between 06:05:01 and 06:06:11 gives:

```
Not parsed: 0
[Alert(ip='203.0.113.10', username='anyasmith', failure_count=6, first_seen=datetime.datetime(2026, 12, 15, 6, 5, 1))]
```

(`Not parsed` is the number of lines skipped as malformed.)

You can also use it as a library:

```python
from parsing import return_data
from filtering import find_attackers

events = return_data("auth.log")
alerts = find_attackers(events, max_failures=5, window_seconds=120)

for alert in alerts:
    print(alert.ip, alert.username, alert.failure_count, alert.first_seen)
```

No third-party dependencies are needed to run it.

## Running the tests

The test suite uses [pytest](https://docs.pytest.org/). From the project root:

```
pip install pytest
python -m pytest -v
```

Run it from the project root so that the tests can import `parsing.py` and `filtering.py`.

The tests cover, among other things:

- the exact boundaries (4 vs. 5 failures, 119 vs. 120 seconds apart),
- failures spread out over time that should not alert,
- unrelated events interleaved with a burst,
- multiple attackers at once, and one IP attacking two accounts,
- a long burst reporting the full `failure_count` while keeping its original `first_seen`,
- input given out of time order, and bursts crossing midnight,
- malformed and blank lines.

## Project structure

```
parsing.py        reads a log file and turns valid lines into events
filtering.py      the Alert dataclass and the detection logic (find_attackers)
tests/            pytest test suite
```

## Known limitations

- **No password-spraying detection.** An IP that tries one or two passwords on many different accounts is not flagged, because no single account reaches the threshold.
- **A successful login does not reset the failure count.** Three failures, a success and two more failures within the window still add up to five.
- **`failure_count` is the biggest single-window count**, not the total number of failures, and two separate bursts from the same IP and username are merged into one alert.
- **Everything runs in memory.** Alerts are not stored anywhere yet.
- **IP addresses are not validated** (only the overall line structure is checked).

## Planned

- Store alerts in PostgreSQL.
- A FastAPI service that accepts login events and exposes the alerts to an admin.
- Connect it to a separate web app so it receives its login attempts, and add a script that simulates an attack for demos.
- Docker and CI (GitHub Actions).