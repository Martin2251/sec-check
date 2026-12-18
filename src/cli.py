from __future__ import annotations

import json
import sys
from typing import Annotated

from rich.console import Console
from rich.table import Table
import typer

from src.auditor import AuditReport, audit_domain

app = typer.Typer(add_completion=False, help="Inspect TLS expiry and HTTP security headers.")
console = Console()


def _render_table(report: AuditReport) -> None:
    table = Table(title=f"Security Audit: {report.host}")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail")

    if report.days_until_expiry is not None:
        cert_status = "PASS" if report.cert_valid and report.days_until_expiry > 14 else "WARN"
        cert_detail = f"{report.days_until_expiry} days left ({report.cert_expires_utc})"
    else:
        cert_status = "FAIL"
        cert_detail = "Unavailable"
    table.add_row("TLS Certificate", cert_status, cert_detail)

    table.add_row(
        "HTTPS Redirect",
        "PASS" if report.redirects_to_https else "WARN",
        report.final_url or "No response",
    )

    for header, value in report.headers.items():
        table.add_row(header, "PRESENT" if value else "MISSING", value or "—")

    console.print(table)
    for err in report.errors:
        console.print(f"[yellow]Error:[/yellow] {err}")


@app.command()
def check(
    domain: Annotated[str, typer.Argument(help="Domain or URL to audit, e.g. example.com")],
    warn_days: Annotated[int, typer.Option(help="Exit non-zero if cert expires within N days")] = 14,
    as_json: Annotated[bool, typer.Option("--json", help="Output raw JSON")] = False,
    strict_headers: Annotated[
        bool, typer.Option("--strict-headers", help="Fail if any core security header is missing")
    ] = False,
) -> None:
    """Audit TLS certificate expiry and HTTP security headers for a domain."""
    report = audit_domain(domain)

    if as_json:
        typer.echo(json.dumps(report.to_dict(), indent=2))
    else:
        _render_table(report)

    missing_headers = [k for k, v in report.headers.items() if not v]
    cert_problem = (
        not report.cert_valid
        or report.days_until_expiry is None
        or report.days_until_expiry <= warn_days
    )
    header_problem = strict_headers and bool(missing_headers)

    if report.errors or cert_problem or header_problem:
        sys.exit(1)


if __name__ == "__main__":
    app()