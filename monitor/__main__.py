import argparse
import os
import time
from pathlib import Path

from monitor.runner import load_config, run_checks, send_alert, write_log


def run_once(config: dict, log_path: Path) -> int:
    results = run_checks(config["targets"])
    write_log(results, log_path)
    for result in results:
        status = "OK  " if result.ok else "FAIL"
        latency = f"{result.latency_ms} ms" if result.latency_ms is not None else ""
        print(f"{status} {result.check:<4} {result.target:<35} {latency:<10} {result.detail}")
    failed = [r for r in results if not r.ok]
    webhook = os.getenv("ALERT_WEBHOOK_URL")
    if failed and webhook:
        send_alert(webhook, failed)
    return len(failed)


def main() -> None:
    parser = argparse.ArgumentParser(prog="monitor")
    parser.add_argument("--config", type=Path, default=Path("targets.yml"))
    parser.add_argument("--log", type=Path, default=Path("logs/checks.csv"))
    parser.add_argument("--every", type=int, help="repeat every N seconds")
    args = parser.parse_args()

    config = load_config(args.config)
    if not args.every:
        raise SystemExit(1 if run_once(config, args.log) else 0)
    while True:
        run_once(config, args.log)
        time.sleep(args.every)


if __name__ == "__main__":
    main()
