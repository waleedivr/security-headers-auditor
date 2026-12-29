"""Security header checks.

Each check answers three questions: is the header there, is its value strong
enough, and what should be done about it. Findings carry a severity so the
score and the terminal report stay consistent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .core_types import Finding

SAFE_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
}

WEAK_REFERRER_POLICIES = {"unsafe-url", "origin-when-cross-origin"}


def _csp_issues(value: str) -> Tuple[List[str], List[str]]:
    """Split CSP weaknesses into serious issues and minor omissions."""
    issues: List[str] = []
    minor: List[str] = []
    lowered = value.lower()
    directives = {}
    for part in lowered.split(";"):
        tokens = part.split()
        if tokens:
            directives[tokens[0]] = tokens[1:]

    if "default-src" not in directives and "script-src" not in directives:
        issues.append("no default-src or script-src directive")
    for name in ("script-src", "default-src"):
        sources = directives.get(name, [])
        if "'unsafe-inline'" in sources:
            issues.append(f"{name} allows 'unsafe-inline'")
        if "'unsafe-eval'" in sources:
            issues.append(f"{name} allows 'unsafe-eval'")
        if "*" in sources:
            issues.append(f"{name} allows every origin (*)")
        if "http:" in sources:
            issues.append(f"{name} allows plain http sources")
    if "object-src" not in directives and "default-src" not in directives:
        issues.append("no object-src directive")
    if "frame-ancestors" not in directives:
        minor.append("no frame-ancestors directive")
    if "report-uri" not in directives and "report-to" not in directives:
        minor.append("no reporting endpoint")
    return issues, minor


def csp_has_frame_ancestors(headers: Dict[str, str]) -> bool:
    csp = (headers.get("content-security-policy") or "").lower()
    return "frame-ancestors" in csp


def check_headers(headers: Dict[str, str], scheme: str, has_csp_frame_ancestors: Optional[bool] = None) -> List[Finding]:
    """Run every header check against a lower-cased header mapping."""
    findings: List[Finding] = []
    if has_csp_frame_ancestors is None:
        has_csp_frame_ancestors = csp_has_frame_ancestors(headers)

    # --- Content-Security-Policy -------------------------------------------
    csp = headers.get("content-security-policy")
    if not csp:
        findings.append(
            Finding(
                name="Content-Security-Policy",
                status="missing",
                severity="high",
                detail="No CSP: any injected script runs with full privileges.",
                recommendation="Start with default-src 'self'; add script-src, object-src 'none' and frame-ancestors 'self'.",
            )
        )
    else:
        issues, minor = _csp_issues(csp)
        if issues:
            findings.append(
                Finding(
                    name="Content-Security-Policy",
                    status="weak",
                    severity="medium",
                    value=csp,
                    detail="CSP present but weak: " + "; ".join(issues[:4]) + ".",
                    recommendation="Remove 'unsafe-inline', '*' and plain http sources; scope script-src tightly.",
                )
            )
        else:
            detail = "CSP present with no weak directive."
            if minor:
                detail = "CSP present; " + "; ".join(minor) + "."
            findings.append(
                Finding(
                    name="Content-Security-Policy",
                    status="present",
                    severity="info",
                    value=csp,
                    detail=detail,
                )
            )

    # --- Strict-Transport-Security ----------------------------------------
    hsts = headers.get("strict-transport-security")
    if scheme != "https":
        findings.append(
            Finding(
                name="Strict-Transport-Security",
                status="missing",
                severity="high",
                detail="The site is served over plain HTTP, so HSTS cannot be set and traffic can be intercepted.",
                recommendation="Serve HTTPS only and redirect every HTTP request to HTTPS.",
            )
        )
    elif not hsts:
        findings.append(
            Finding(
                name="Strict-Transport-Security",
                status="missing",
                severity="high",
                detail="No HSTS: a first visit over HTTP can be downgraded.",
                recommendation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            )
        )
    else:
        lowered = hsts.lower()
        max_age = 0
        for token in lowered.split(";"):
            token = token.strip()
            if token.startswith("max-age="):
                try:
                    max_age = int(token.split("=", 1)[1].strip())
                except ValueError:
                    max_age = 0
        notes: List[str] = []
        if max_age < 15552000:
            notes.append(f"max-age is {max_age}s, under the 180-day minimum")
        if "includesubdomains" not in lowered:
            notes.append("includeSubDomains is missing")
        if notes:
            findings.append(
                Finding(
                    name="Strict-Transport-Security",
                    status="weak",
                    severity="medium",
                    value=hsts,
                    detail="HSTS present but weak: " + "; ".join(notes) + ".",
                    recommendation="Use max-age=31536000; includeSubDomains; preload once you are ready for it.",
                )
            )
        else:
            findings.append(
                Finding(
                    name="Strict-Transport-Security",
                    status="present",
                    severity="info",
                    value=hsts,
                    detail="HSTS enforced with a long max-age.",
                )
            )

    # --- X-Frame-Options ---------------------------------------------------
    xfo = headers.get("x-frame-options")
    if not xfo:
        if has_csp_frame_ancestors:
            findings.append(
                Finding(
                    name="X-Frame-Options",
                    status="missing",
                    severity="info",
                    detail="Not set, but CSP frame-ancestors covers clickjacking.",
                )
            )
        else:
            findings.append(
                Finding(
                    name="X-Frame-Options",
                    status="missing",
                    severity="medium",
                    detail="No clickjacking protection: the page can be framed by any origin.",
                    recommendation="Send X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.",
                )
            )
    else:
        value = xfo.strip().lower()
        if value.startswith("allow-from"):
            findings.append(
                Finding(
                    name="X-Frame-Options",
                    status="weak",
                    severity="low",
                    value=xfo,
                    detail="ALLOW-FROM is deprecated and ignored by current browsers.",
                    recommendation="Use CSP frame-ancestors for allow-lists, and DENY or SAMEORIGIN here.",
                )
            )
        elif value in {"deny", "sameorigin"}:
            findings.append(
                Finding(name="X-Frame-Options", status="present", severity="info", value=xfo, detail="Clickjacking protection is on.")
            )
        else:
            findings.append(
                Finding(
                    name="X-Frame-Options",
                    status="weak",
                    severity="low",
                    value=xfo,
                    detail="Unrecognised value; browsers will ignore it.",
                    recommendation="Use DENY or SAMEORIGIN.",
                )
            )

    # --- X-Content-Type-Options -------------------------------------------
    nosniff = headers.get("x-content-type-options")
    if not nosniff:
        findings.append(
            Finding(
                name="X-Content-Type-Options",
                status="missing",
                severity="medium",
                detail="Without nosniff, browsers may sniff a response into a different type.",
                recommendation="Send X-Content-Type-Options: nosniff.",
            )
        )
    elif nosniff.strip().lower() == "nosniff":
        findings.append(
            Finding(name="X-Content-Type-Options", status="present", severity="info", value=nosniff, detail="MIME sniffing is disabled.")
        )
    else:
        findings.append(
            Finding(
                name="X-Content-Type-Options",
                status="weak",
                severity="low",
                value=nosniff,
                detail="Only 'nosniff' is a valid value.",
                recommendation="Send X-Content-Type-Options: nosniff.",
            )
        )

    # --- Referrer-Policy ---------------------------------------------------
    referrer = headers.get("referrer-policy")
    if not referrer:
        findings.append(
            Finding(
                name="Referrer-Policy",
                status="missing",
                severity="low",
                detail="Full URLs leak to third parties through the Referer header.",
                recommendation="Send Referrer-Policy: strict-origin-when-cross-origin.",
            )
        )
    else:
        value = referrer.strip().lower()
        policies = [token.strip() for token in value.split(",") if token.strip()]
        # Browsers apply the last policy they recognise in a comma-separated list.
        effective = policies[-1] if policies else ""
        if effective in WEAK_REFERRER_POLICIES:
            findings.append(
                Finding(
                    name="Referrer-Policy",
                    status="weak",
                    severity="low",
                    value=referrer,
                    detail="The policy still sends full URLs or origins to third parties.",
                    recommendation="Use strict-origin-when-cross-origin or no-referrer.",
                )
            )
        elif effective in SAFE_REFERRER_POLICIES:
            findings.append(
                Finding(name="Referrer-Policy", status="present", severity="info", value=referrer, detail="Referrer data is limited.")
            )
        else:
            findings.append(
                Finding(
                    name="Referrer-Policy",
                    status="weak",
                    severity="low",
                    value=referrer,
                    detail="Unrecognised policy; browsers fall back to their default.",
                    recommendation="Use strict-origin-when-cross-origin.",
                )
            )

    # --- Permissions-Policy ------------------------------------------------
    permissions = headers.get("permissions-policy") or headers.get("feature-policy")
    if not permissions:
        findings.append(
            Finding(
                name="Permissions-Policy",
                status="missing",
                severity="low",
                detail="Browser features (camera, microphone, geolocation) are not restricted.",
                recommendation="Send Permissions-Policy: geolocation=(), camera=(), microphone=().",
            )
        )
    else:
        findings.append(
            Finding(name="Permissions-Policy", status="present", severity="info", value=permissions, detail="Feature access is scoped.")
        )

    # --- Cross-origin isolation (extra credit, never penalised) -----------
    coop = headers.get("cross-origin-opener-policy")
    if coop:
        findings.append(Finding(name="Cross-Origin-Opener-Policy", status="present", severity="info", value=coop, detail="Opener isolation is on."))
    corp = headers.get("cross-origin-resource-policy")
    if corp:
        findings.append(Finding(name="Cross-Origin-Resource-Policy", status="present", severity="info", value=corp, detail="Resource isolation is on."))

    return findings


def csp_has_frame_ancestors(headers: Dict[str, str]) -> bool:
    csp = (headers.get("content-security-policy") or "").lower()
    return "frame-ancestors" in csp
