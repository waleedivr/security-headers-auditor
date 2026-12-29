"""security-headers-auditor: audit the security posture of a live website.

    from security_audit import audit_url, render

    audit = audit_url("https://example.com")
    print(render(audit))
    print(audit.grade, audit.score)

Checks: Content-Security-Policy, HSTS, X-Frame-Options,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cross-origin
isolation headers, TLS certificate and protocol, redirect chain, server
banners and cookie flags. Standard library only.
"""

from .core import Options, audit_url
from .core_types import Audit, Finding, score_findings
from .http_client import FetchError, fetch, normalize_url
from .report import render, summary_table, to_json
from .tls import inspect_tls

__version__ = "1.0.0"

__all__ = [
    "Audit",
    "FetchError",
    "Finding",
    "Options",
    "audit_url",
    "fetch",
    "inspect_tls",
    "normalize_url",
    "render",
    "score_findings",
    "summary_table",
    "to_json",
    "__version__",
]
