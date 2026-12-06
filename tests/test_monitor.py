import csv
import socket
from datetime import datetime, timedelta, timezone

import pytest
import requests

from monitor import checks
from monitor.checks import CheckResult
from monitor.runner import load_config, run_checks, send_alert, write_log


class FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_dns_ok(monkeypatch):
    fake = [(None, None, None, None, ("140.82.121.4", 0))] * 2
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port: fake)
    result = checks.check_dns("github.com")
    assert result.ok
    assert result.detail == "140.82.121.4"


def test_dns_fail(monkeypatch):
    def fail(host, port):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert not checks.check_dns("does-not-exist.example").ok


def test_tcp_open(monkeypatch):
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout: FakeSocket())
    result = checks.check_tcp("example.com", 443)
    assert result.ok
    assert result.target == "example.com:443"


def test_tcp_closed(monkeypatch):
    def refuse(addr, timeout):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", refuse)
    assert not checks.check_tcp("example.com", 8080).ok


class FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code
        self.elapsed = timedelta(milliseconds=120)


@pytest.mark.parametrize("status, ok", [(200, True), (503, False)])
def test_http_status(monkeypatch, status, ok):
    monkeypatch.setattr(requests, "get", lambda url, timeout: FakeResponse(status))
    result = checks.check_http("https://example.com")
    assert result.ok is ok
    assert result.latency_ms == 120.0


def test_http_timeout(monkeypatch):
    def timeout(url, timeout):
        raise requests.Timeout("timed out")

    monkeypatch.setattr(requests, "get", timeout)
    assert not checks.check_http("https://example.com").ok


@pytest.mark.parametrize("days, ok", [(60, True), (5, False)])
def test_tls_expiry(monkeypatch, days, ok):
    expires = datetime.now(timezone.utc) + timedelta(days=days, hours=1)

    class FakeTLS(FakeSocket):
        def getpeercert(self):
            return {"notAfter": expires.strftime("%b %d %H:%M:%S %Y GMT")}

    class FakeContext:
        def wrap_socket(self, sock, server_hostname):
            return FakeTLS()

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout: FakeSocket())
    monkeypatch.setattr(checks.ssl, "create_default_context", lambda: FakeContext())
    result = checks.check_tls_expiry("example.com")
    assert result.ok is ok
    assert f"{days} days" in result.detail


def test_run_checks_uses_config(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "monitor.runner.check_dns", lambda h: calls.append("dns") or CheckResult(h, "dns", True, "")
    )
    monkeypatch.setattr(
        "monitor.runner.check_tcp",
        lambda h, p: calls.append(f"tcp{p}") or CheckResult(h, "tcp", True, ""),
    )
    monkeypatch.setattr(
        "monitor.runner.check_http",
        lambda u, s: calls.append("http") or CheckResult(u, "http", True, ""),
    )
    results = run_checks([{"host": "a.com", "ports": [80, 443], "url": "https://a.com"}])
    assert calls == ["dns", "tcp80", "tcp443", "http"]
    assert len(results) == 4


def test_load_config_without_targets(tmp_path):
    path = tmp_path / "targets.yml"
    path.write_text("targets: []")
    with pytest.raises(ValueError):
        load_config(path)


def test_write_log_appends(tmp_path):
    log = tmp_path / "logs" / "checks.csv"
    result = CheckResult("a.com", "dns", True, "1.2.3.4", 3.2)
    write_log([result], log)
    write_log([result], log)
    rows = list(csv.DictReader(log.open(encoding="utf-8")))
    assert len(rows) == 2
    assert rows[0]["target"] == "a.com"


def test_send_alert(monkeypatch):
    sent = {}
    monkeypatch.setattr(requests, "post", lambda url, json, timeout: sent.update(json))
    send_alert("https://hooks.example.com/x", [CheckResult("a.com:22", "tcp", False, "refused")])
    assert "1 check(s) failed" in sent["text"]
    assert "TCP a.com:22" in sent["text"]
