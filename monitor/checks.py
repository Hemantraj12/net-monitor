import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import requests


@dataclass
class CheckResult:
    target: str
    check: str
    ok: bool
    detail: str
    latency_ms: float | None = None


def check_dns(host: str) -> CheckResult:
    start = time.perf_counter()
    try:
        addresses = sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except socket.gaierror as error:
        return CheckResult(host, "dns", False, f"lookup failed: {error}")
    latency = (time.perf_counter() - start) * 1000
    return CheckResult(host, "dns", True, ", ".join(addresses), round(latency, 1))


def check_tcp(host: str, port: int, timeout: float = 3) -> CheckResult:
    target = f"{host}:{port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency = (time.perf_counter() - start) * 1000
    except OSError as error:
        return CheckResult(target, "tcp", False, f"connection failed: {error}")
    return CheckResult(target, "tcp", True, "port open", round(latency, 1))


def check_http(url: str, expected_status: int = 200, timeout: float = 5) -> CheckResult:
    try:
        response = requests.get(url, timeout=timeout)
    except requests.RequestException as error:
        return CheckResult(url, "http", False, f"request failed: {error}")
    latency = response.elapsed.total_seconds() * 1000
    ok = response.status_code == expected_status
    return CheckResult(url, "http", ok, f"status {response.status_code}", round(latency, 1))


def check_tls_expiry(host: str, warn_days: int = 14, port: int = 443) -> CheckResult:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except (OSError, ssl.SSLError) as error:
        return CheckResult(host, "tls", False, f"tls failed: {error}")
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )
    days_left = (expires - datetime.now(timezone.utc)).days
    detail = f"certificate expires in {days_left} days"
    return CheckResult(host, "tls", days_left >= warn_days, detail)
