import csv
from datetime import datetime
from pathlib import Path

import requests
import yaml

from monitor.checks import CheckResult, check_dns, check_http, check_tcp, check_tls_expiry

LOG_FIELDS = ["time", "target", "check", "ok", "latency_ms", "detail"]


def load_config(path: Path) -> dict:
    config = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not config.get("targets"):
        raise ValueError("config has no targets")
    return config


def run_checks(targets: list[dict]) -> list[CheckResult]:
    results = []
    for target in targets:
        host = target["host"]
        results.append(check_dns(host))
        for port in target.get("ports", []):
            results.append(check_tcp(host, port))
        if "url" in target:
            results.append(check_http(target["url"], target.get("expected_status", 200)))
        if target.get("tls"):
            results.append(check_tls_expiry(host, target.get("tls_warn_days", 14)))
    return results


def write_log(results: list[CheckResult], log_path: Path) -> None:
    new_file = not log_path.exists()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now().isoformat(timespec="seconds")
    with log_path.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=LOG_FIELDS)
        if new_file:
            writer.writeheader()
        for result in results:
            writer.writerow(
                {
                    "time": now,
                    "target": result.target,
                    "check": result.check,
                    "ok": result.ok,
                    "latency_ms": result.latency_ms,
                    "detail": result.detail,
                }
            )


def send_alert(webhook_url: str, failed: list[CheckResult]) -> None:
    lines = [f"- {r.check.upper()} {r.target}: {r.detail}" for r in failed]
    text = f"net-monitor: {len(failed)} check(s) failed\n" + "\n".join(lines)
    requests.post(webhook_url, json={"text": text}, timeout=5)
