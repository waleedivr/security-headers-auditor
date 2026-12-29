# security-headers-auditor

A command-line security audit for a live website: security headers, TLS
certificate and protocol, redirect behaviour, server banners and cookie flags.
One file of findings, one score, and a JSON report you can put in CI.

Standard library only. Nothing to install, nothing to configure, no API key.

```bash
python -m security_audit example.com
```

## What it checks

| Area | Checks | Worst severity |
| --- | --- | --- |
| Content-Security-Policy | missing policy, `unsafe-inline`, `unsafe-eval`, `*`, plain `http:` sources, missing `frame-ancestors` | high |
| Strict-Transport-Security | missing HSTS, `max-age` under 180 days, missing `includeSubDomains`, HSTS impossible over plain HTTP | high |
| X-Frame-Options | missing clickjacking protection, deprecated `ALLOW-FROM`, unknown values | medium |
| X-Content-Type-Options | missing or invalid `nosniff` | medium |
| Referrer-Policy | missing policy, `unsafe-url`, unrecognised values | low |
| Permissions-Policy | missing feature restrictions | low |
| TLS | certificate expiry, verification failure, TLS 1.0/1.1, weak cipher | high |
| Redirects | no HTTPS upgrade, HTTPS to HTTP downgrade, cross-host hops, chains over 3 hops | high |
| Cookies | missing `Secure`, `HttpOnly`, `SameSite`, `SameSite=None` without `Secure` | medium |
| Information leaks | versioned `Server` / `X-Powered-By` / `X-AspNet-Version`, stack traces, open directory listings | medium |

It also reports the good news (cross-origin isolation headers, a clean banner,
a long-lived certificate) so a clean site does not look like a blank page.

## Install

```bash
git clone https://github.com/waleedivr/security-headers-auditor.git
cd security-headers-auditor
python -m security_audit example.com
```

Python 3.8 or newer, no dependencies. Optionally install the `security-audit`
command:

```bash
pip install -e .
security-audit example.com
```

## Usage

```bash
# one site
python -m security_audit example.com

# several at once, with a one-line summary table
python -m security_audit github.com example.com cloudflare.com

# machine-readable, written to a file
python -m security_audit example.com --json --output report.json

# fail a build when the score drops below 80
python -m security_audit example.com --fail-under 80
```

| Flag | Meaning |
| --- | --- |
| `--json` | print the report as JSON |
| `--output PATH` | also write the JSON report to a file |
| `--fail-under SCORE` | exit 1 when any score is below this value |
| `--timeout SECONDS` | per-request timeout, default 10 |
| `--max-redirects N` | give up after N redirects, default 8 |
| `--insecure` | do not verify TLS certificates (the problem is still reported) |
| `--no-color` | plain text, useful in logs |

Exit codes: `0` every URL was audited and met `--fail-under`, `1` a score fell
below it, `2` at least one URL could not be reached.

Hosts without a scheme are treated as `https://`. `http://` targets are audited
too, and the missing HTTPS upgrade is reported.

## Example output

```
Security audit  https://github.com/
  final URL  https://github.com/  (200 OK, 404 ms)
  grade      C   score 78/100   1 medium  2 low  10 info
────────────────────────────────────────────────────────────────────────────────────────
Security headers
  NOTE  Permissions-Policy
        Browser features (camera, microphone, geolocation) are not restricted.
        fix: Send Permissions-Policy: geolocation=(), camera=(), microphone=().
  OK    Content-Security-Policy        default-src 'none'; base-uri 'self'; child-src github.githubass…
        CSP present; no reporting endpoint.
  OK    Referrer-Policy                origin-when-cross-origin, strict-origin-when-cross-origin
        Referrer data is limited.
  OK    Strict-Transport-Security      max-age=31536000; includeSubdomains; preload
        HSTS enforced with a long max-age.
  OK    X-Content-Type-Options         nosniff
        MIME sniffing is disabled.
  OK    X-Frame-Options                deny
        Clickjacking protection is on.

TLS
  OK    Certificate expiry
        valid for another 88 day(s)
  OK    TLS protocol
        TLSv1.3 negotiated

Cookies
  WEAK  Cookie '_octo'                 _octo=GH1.1.1442936115.1798581613
        HttpOnly is missing
        fix: Set session cookies with Secure; HttpOnly; SameSite=Lax (or Strict).
  OK    Cookie '_gh_sess'
        Secure, HttpOnly and SameSite are set
  OK    Cookie 'logged_in'
        Secure, HttpOnly and SameSite are set

Information leaks
  WEAK  server                         github.com
        the server advertises 'server: github.com'
        fix: Remove the server header or reduce it to a product name with no version.

Certificate
  issuer    Let's Encrypt
  valid     2026-12-27 23:42 UTC -> 2027-03-27 23:42 UTC  (88 days left)
  protocol  TLSv1.3 / TLS_AES_128_GCM_SHA256 (128 bits)
  names     github.com, www.github.com

Fix first
  1. Cookie '_octo': Set session cookies with Secure; HttpOnly; SameSite=Lax (or Strict).
```

## JSON output

```json
{
  "target": "https://example.com/",
  "final_url": "https://example.com/",
  "status_code": 200,
  "grade": "F",
  "score": 11,
  "counts": {"high": 2, "medium": 2, "low": 3, "info": 3},
  "tls": {
    "verified": true,
    "protocol": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "key_bits": 256,
    "issuer": {"organizationName": "SSL Corporation"},
    "not_after": "2027-02-22 23:53 UTC",
    "days_remaining": 55
  },
  "redirects": [],
  "banners": {"server": "cloudflare"},
  "cookies": [],
  "findings": [
    {
      "name": "Content-Security-Policy",
      "area": "headers",
      "status": "missing",
      "severity": "high",
      "detail": "No CSP: any injected script runs with full privileges.",
      "recommendation": "Start with default-src 'self'; add script-src, object-src 'none' and frame-ancestors 'self'."
    }
  ]
}
```

`findings` is sorted by severity. `status` is `present`, `weak` or `missing`;
`severity` is `high`, `medium`, `low` or `info`. One URL prints an object, several
print an array.

## Scoring

Start at 100 and subtract 25 per high, 12 per medium and 5 per low finding;
`present` and `info` findings never cost anything. Grades: A 90+, B 80+, C 70+,
D 60+, F below 60. The score is a quick signal, not a certification: read the
findings.

## Use in CI

```yaml
name: security audit
on: [push, workflow_dispatch]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m security_audit https://example.com --fail-under 80 --no-color
```

## Use it from Python

```python
from security_audit import audit_url, render

audit = audit_url("https://example.com")
print(render(audit))
print(audit.grade, audit.score)
for finding in audit.of_severity("high"):
    print(finding.name, "->", finding.recommendation)
```

`audit_url` never raises on a network failure: it returns an `Audit` with
`error` set, so a batch run always produces a report.

## Project layout

```
security_audit/
  http_client.py   HTTP GET with a hand-rolled redirect chain, raw headers, cookies
  headers.py       the six header checks, CSP and HSTS value analysis
  tls.py           certificate identity, validity window, protocol and cipher
  redirects.py     HTTPS upgrade, downgrades, cross-host hops, chain length
  leaks.py         server banners, body signatures, cookie flags
  core.py          orchestration and scoring
  core_types.py    Finding, Audit, score_findings
  report.py        terminal report, JSON, summary table
  cli.py           argument parsing and exit codes
tests/
  test_security_audit.py   29 offline tests against a local HTTP server
```

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite starts a local HTTP server and audits it, so it needs no internet:
header checks, weak-value detection, redirect chains and downgrades, cookie
flags, scoring boundaries, JSON and text rendering, and a TLS failure path.

## Scope and responsible use

This is a passive, unauthenticated check of one URL per run: it reads what the
server sends to any visitor. It does not crawl, log in, fuzz, or attempt any
exploit. Audit sites you own or have permission to test.

## License

MIT. See [LICENSE](LICENSE).
