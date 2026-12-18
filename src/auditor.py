from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import socket
import ssl

import certifi
import httpx

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


@dataclass
class AuditReport:
    host: str
    cert_valid: bool
    cert_expires_utc: str | None
    days_until_expiry: int | None
    redirects_to_https: bool
    final_url: str | None
    status_code: int | None
    headers: dict[str, str | None]
    errors: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_host(target: str) -> str:
    cleaned = target.strip().lower()
    for prefix in ("https://", "http://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    return cleaned.split("/", 1)[0].split(":", 1)[0]


def check_tls_expiry(host: str, timeout: float = 5.0) -> tuple[bool, str | None, int | None, str | None]:
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return False, None, None, f"TLS verification failed: {exc.reason}"
    except OSError as exc:
        return False, None, None, f"TLS connection failed: {exc}"

    not_after = cert.get("notAfter") if cert else None
    if not not_after:
        return False, None, None, "Certificate missing notAfter field"

    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = int((expiry - now).total_seconds() // 86400)
    return days_left >= 0, expiry.isoformat(), days_left, None


def audit_domain(target: str, timeout: float = 8.0) -> AuditReport:
    host = normalize_host(target)
    errors: list[str] = []

    cert_valid, expires_iso, days_left, tls_err = check_tls_expiry(host, timeout=min(timeout, 5.0))
    if tls_err:
        errors.append(tls_err)

    redirects_to_https = False
    final_url: str | None = None
    status_code: int | None = None
    header_map: dict[str, str | None] = {h: None for h in SECURITY_HEADERS}

    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            http_resp = client.get(f"http://{host}")
            location = http_resp.headers.get("location", "")
            if http_resp.status_code in (301, 302, 307, 308) and location.lower().startswith("https://"):
                redirects_to_https = True
    except httpx.HTTPError as exc:
        errors.append(f"HTTP redirect check failed: {exc}")

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://{host}")
            status_code = resp.status_code
            final_url = str(resp.url)
            if final_url.startswith("https://") and status_code < 400:
                redirects_to_https = redirects_to_https or True
            lower_headers = {k.lower(): v for k, v in resp.headers.items()}
            for name in SECURITY_HEADERS:
                header_map[name] = lower_headers.get(name)
    except httpx.HTTPError as exc:
        errors.append(f"HTTPS request failed: {exc}")

    return AuditReport(
        host=host,
        cert_valid=cert_valid,
        cert_expires_utc=expires_iso,
        days_until_expiry=days_left,
        redirects_to_https=redirects_to_https,
        final_url=final_url,
        status_code=status_code,
        headers=header_map,
        errors=errors,
    )