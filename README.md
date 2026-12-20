# sec-check

A lightweight Python CLI for auditing TLS certificate expiry, HTTPS redirects, and core HTTP security headers—with Rich table output and `--json` support for CI checks.

I built sec-check, a small Python CLI for auditing TLS certificate expiry, HTTPS redirects, and core HTTP security headers, with Rich tables for humans and --json plus exit-code flags for CI. The interesting part wasn't the checks themselves—it was keeping the auditor separate from the CLI so I could mock sockets and httpx for fast offline pytest runs, and explicitly passing certifi into the TLS context after hitting macOS Python's default CA-bundle quirk instead of bypassing verification.

## Quick start

```bash
uv sync
uv run sec-check example.com
uv run sec-check example.com --json
uv run sec-check example.com --strict-headers
```

## Sample output

```text
                          Security Audit: example.com
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check                     ┃ Status  ┃ Detail                                 ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ TLS Certificate           │ PASS    │ 66 days left                           │
│                           │         │ (2027-02-22T23:53:08+00:00)            │
│ HTTPS Redirect            │ PASS    │ [https://example.com](https://example.com)                    │
│ strict-transport-security │ MISSING │ —                                      │
│ content-security-policy   │ MISSING │ —                                      │
│ x-frame-options           │ MISSING │ —                                      │
│ x-content-type-options    │ MISSING │ —                                      │
│ referrer-policy           │ MISSING │ —                                      │
│ permissions-policy        │ MISSING │ —                                      │
└───────────────────────────┴─────────┴────────────────────────────────────────┘
```

## Flags

- `--warn-days`: Exit non-zero if the certificate expires within `N` days (default: `14`).
- `--strict-headers`: Exit non-zero if any checked security header is missing.
- `--json`: Print raw JSON instead of the table.

## Tests

```bash
uv run pytest
```
