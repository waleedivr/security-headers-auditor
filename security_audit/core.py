"""Audit orchestration: fetch the page, run every check, score the result."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import List, Optional

from .core_types import Audit, Finding, score_findings
from .headers import check_headers, csp_has_frame_ancestors
from .http_client import FetchError, Response, fetch, normalize_url
from .leaks import check_banners, check_cookies
from .redirects import analyze_redirects
from .tls import inspect_tls, tls_findings


@dataclass
class Options:
    """How to run the audit."""

    timeout: float = 10.0
    max_redirects: int = 8
    verify_tls: bool = True
    insecure_fallback: bool = True


def audit_url(url: str, options: Optional[Options] = None) -> Audit:
    """Audit one URL and return a scored ``Audit``.

    Network failures come back as ``Audit(error=...)`` rather than exceptions,
    so a batch of URLs always produces a report.
    """
    options = options or Options()
    started = time.perf_counter()
    audit = Audit(target=url)

    try:
        target = normalize_url(url)
    except FetchError as exc:
        audit.error = str(exc)
        audit.elapsed_ms = (time.perf_counter() - started) * 1000
        return audit
    audit.target = target

    try:
        response = fetch(
            target,
            timeout=options.timeout,
            max_redirects=options.max_redirects,
            verify_tls=options.verify_tls,
        )
    except FetchError as exc:
        certificate_problem = "certificate" in str(exc).lower()
        if options.insecure_fallback and options.verify_tls and certificate_problem:
            try:
                response = fetch(
                    target,
                    timeout=options.timeout,
                    max_redirects=options.max_redirects,
                    verify_tls=False,
                )
                response.insecure_fallback = True
            except FetchError as inner:
                audit.error = f"{inner} (the certificate also failed to verify: {exc})"
                audit.elapsed_ms = (time.perf_counter() - started) * 1000
                return audit
        else:
            audit.error = str(exc)
            audit.elapsed_ms = (time.perf_counter() - started) * 1000
            return audit

    findings: List[Finding] = []
    findings.extend(_http_status_finding(response))
    findings.extend(check_headers(response.headers, response.scheme, csp_has_frame_ancestors(response.headers)))
    findings.extend(analyze_redirects([hop.to_dict() for hop in response.hops], target, response.final_url))

    banner_findings, banners = check_banners(response.headers, response.body)
    findings.extend(banner_findings)

    cookie_findings, cookies = check_cookies(response.set_cookies, response.scheme)
    findings.extend(cookie_findings)

    tls_info = None
    if response.scheme == "https":
        info = inspect_tls(response.host, response.port, timeout=options.timeout)
        tls_info = info.to_dict()
        findings.extend(tls_findings(info))

    score, grade = score_findings(findings)

    audit.final_url = response.final_url
    audit.status_code = response.status
    audit.reason = response.reason
    audit.findings = findings
    audit.tls = tls_info
    audit.redirects = [hop.to_dict() for hop in response.hops]
    audit.banners = banners
    audit.cookies = cookies
    audit.score = score
    audit.grade = grade
    audit.elapsed_ms = (time.perf_counter() - started) * 1000
    return audit


def _http_status_finding(response: Response) -> List[Finding]:
    if response.status >= 500:
        return [
            Finding(
                name="HTTP status",
                area="http",
                status="weak",
                severity="medium",
                detail=f"the server answered {response.status} {response.reason}".strip(),
                recommendation="Check the server logs; error pages leak stack traces and hurt availability.",
            )
        ]
    if response.status >= 400:
        return [
            Finding(
                name="HTTP status",
                area="http",
                status="weak",
                severity="low",
                detail=f"the server answered {response.status} {response.reason}".strip(),
                recommendation="Audit a URL that returns a normal page; error pages are configured differently.",
            )
        ]
    return [
        Finding(
            name="HTTP status",
            area="http",
            status="present",
            severity="info",
            detail=f"{response.status} {response.reason}".strip(),
        )
    ]
