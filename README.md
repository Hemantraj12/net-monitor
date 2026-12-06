# net-monitor

![CI](https://github.com/Hemantraj12/net-monitor/actions/workflows/ci.yml/badge.svg)

A simple Python script that checks if servers and websites are reachable. You list your targets in a YAML file and it checks DNS, open ports, HTTP status and how many days the TLS certificate has left. Results go into a CSV log, and if something fails it can send an alert to a webhook (for example Slack or Discord).

I made it because I wanted to understand the networking side better (DNS, TCP, TLS) and also have something that runs on its own instead of me opening sites by hand to see if they work.

## What it checks

| Check | How | Fails when |
|---|---|---|
| DNS | `socket.getaddrinfo` | the name can't be resolved |
| TCP | opens a socket to each port | connection refused or timeout |
| HTTP | `requests.get` | status is not the expected one, or no response |
| TLS | reads the certificate with `ssl` | certificate expires in fewer than `tls_warn_days` days (default 14) |

Latency is measured for DNS, TCP and HTTP.

## Setup

```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Mac/Linux
pip install -r requirements.txt
```

## Config

`targets.yml`:

```yaml
targets:
  - host: github.com
    ports: [22, 443]
    url: https://github.com
    tls: true

  - host: www.rtu.lv
    ports: [443]
    url: https://www.rtu.lv
    tls: true
    tls_warn_days: 30
```

## Usage

Run once:

```bash
python -m monitor
```

Output looks like this:

```
OK   dns  github.com                          31.9 ms    140.82.114.3
OK   tcp  github.com:443                      0.6 ms     port open
OK   http https://github.com                  149.3 ms   status 200
OK   tls  github.com                                     certificate expires in 57 days
```

Run every 5 minutes:

```bash
python -m monitor --every 300
```

The exit code is 1 when any check fails, so it also works from cron or Windows Task Scheduler.

Every run is added to `logs/checks.csv`, so you can open it in Excel or pandas later to look at latency over time.

### Alerts

Set a webhook URL and failed checks get posted there:

```bash
export ALERT_WEBHOOK_URL=https://hooks.slack.com/services/...
python -m monitor
```

## Tests

```bash
pytest -v
```

The tests mock the network calls so they run without internet. GitHub Actions runs Ruff and the tests on every push.

## Ideas for later

- run the checks in parallel with `asyncio`
- a small dashboard showing the CSV history
- ping (ICMP) check
