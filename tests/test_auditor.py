from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import pytest

from src.auditor import AuditReport, audit_domain, check_tls_expiry, normalize_host


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("HTTPS://Example.COM/path?q=1", "example.com"),
        ("http://sub.domain.co.uk:8443/health", "sub.domain.co.uk"),
        ("  api.example.org  ", "api.example.org"),
    ],
)
def test_normalize_host(raw: str, expected: str) -> None:
    assert normalize_host(raw) == expected


def test_check_tls_expiry_valid_cert(monkeypatch: pytest.MonkeyPatch) -> None:
    future = (datetime.now(timezone.utc) + timedelta(days=45)).strftime("%b %d %H:%M:%S %Y GMT")

    class DummyTLS:
        def getpeercert(self) -> dict[str, str]:
            return {"notAfter": future}

        def __enter__(self) -> DummyTLS:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class DummySock:
        def __enter__(self) -> DummySock:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class DummyCtx:
        def wrap_socket(self, sock: DummySock, server_hostname: str) -> DummyTLS:
            assert server_hostname == "example.com"
            return DummyTLS()

    monkeypatch.setattr("src.auditor.ssl.create_default_context", lambda cafile=None: DummyCtx())
    monkeypatch.setattr("src.auditor.socket.create_connection", lambda addr, timeout=5.0: DummySock())

    valid, expires_iso, days_left, err = check_tls_expiry("example.com")
    assert valid is True
    assert err is None
    assert expires_iso is not None
    assert days_left is not None and 44 <= days_left <= 45


def test_audit_report_to_dict_serializable() -> None:
    report = AuditReport(
        host="example.com",
        cert_valid=True,
        cert_expires_utc="2027-02-22T23:53:08+00:00",
        days_until_expiry=66,
        redirects_to_https=True,
        final_url="https://example.com",
        status_code=200,
        headers={"strict-transport-security": "max-age=31536000"},
        errors=[],
    )
    payload = json.loads(json.dumps(report.to_dict()))
    assert payload["host"] == "example.com"
    assert payload["days_until_expiry"] == 66


def test_audit_domain_collects_errors_on_unreachable_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_tls(*args: object, **kwargs: object) -> tuple[bool, None, None, str]:
        return False, None, None, "TLS connection failed: offline"

    class FailingClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> FailingClient:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def get(self, url: str) -> object:
            raise OSError("offline")

    monkeypatch.setattr("src.auditor.check_tls_expiry", fail_tls)
    monkeypatch.setattr("src.auditor.httpx.Client", FailingClient)

    # httpx.HTTPError is caught; OSError isn't, so test HTTPError explicitly
    import httpx

    class HTTPErrorClient(FailingClient):
        def get(self, url: str) -> object:
            raise httpx.ConnectError("offline")

    monkeypatch.setattr("src.auditor.httpx.Client", HTTPErrorClient)

    report = audit_domain("offline.invalid")
    assert report.cert_valid is False
    assert len(report.errors) == 3