"""Information leaks: server banners, framework headers, cookie flags.

None of these break a site on their own. Together they tell an attacker which
versions to try and which session cookies can be stolen.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from .core_types import Finding

BANNER_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-runtime",
    "x-debug-token",
    "via",
)

BODY_SIGNATURES: Tuple[Tuple[str, str], ...] = (
    ("wp-content", "WordPress"),
    ("Drupal.settings", "Drupal"),
    ("/sites/default/files", "Drupal"),
    ("Joomla!", "Joomla"),
    ("Traceback (most recent call last)", "a Python traceback"),
    ("SQLSTATE[", "a database error"),
    ("Fatal error:", "a PHP fatal error"),
    ("Index of /", "an open directory listing"),
)


def check_banners(headers: Dict[str, str], body: str = "") -> Tuple[List[Finding], Dict[str, str]]:
    """Report version-revealing headers and obvious stack traces."""
    findings: List[Finding] = []
    found: Dict[str, str] = {}

    for header in BANNER_HEADERS:
        value = headers.get(header)
        if not value:
            continue
        found[header] = value
        severity = "low"
        if any(character.isdigit() for character in value):
            severity = "medium"
        findings.append(
            Finding(
                name=header,
                area="leaks",
                status="weak",
                severity=severity,
                value=value,
                detail=f"the server advertises '{header}: {value}'",
                recommendation=f"Remove the {header} header or reduce it to a product name with no version.",
            )
        )

    for marker, label in BODY_SIGNATURES:
        if marker in body:
            findings.append(
                Finding(
                    name="Response body",
                    area="leaks",
                    status="weak",
                    severity="medium" if ("error" in label or "traceback" in label) else "low",
                    value=marker,
                    detail=f"the page exposes {label}",
                    recommendation="Turn off debug output in production and block directory listings.",
                )
            )
            break

    if not found:
        findings.append(
            Finding(
                name="Server banners",
                area="leaks",
                status="present",
                severity="info",
                detail="no version-revealing headers",
            )
        )
    return findings, found


def check_cookies(set_cookies: List[str], scheme: str) -> Tuple[List[Finding], List[Dict[str, object]]]:
    """Check Secure, HttpOnly and SameSite on every cookie that was set."""
    findings: List[Finding] = []
    cookies: List[Dict[str, object]] = []

    for raw in set_cookies:
        parts = [part.strip() for part in raw.split(";") if part.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attributes = {part.split("=", 1)[0].strip().lower(): part for part in parts[1:]}
        secure = "secure" in attributes
        http_only = "httponly" in attributes
        same_site = attributes.get("samesite", "")
        same_site_value = same_site.split("=", 1)[1].strip().lower() if "=" in same_site else ""

        cookies.append(
            {
                "name": name,
                "secure": secure,
                "http_only": http_only,
                "same_site": same_site_value or None,
            }
        )

        problems: List[str] = []
        if scheme == "https" and not secure:
            problems.append("Secure is missing")
        if not http_only:
            problems.append("HttpOnly is missing")
        if not same_site_value:
            problems.append("SameSite is missing")
        elif same_site_value == "none" and not secure:
            problems.append("SameSite=None requires Secure")

        if problems:
            findings.append(
                Finding(
                    name=f"Cookie '{name}'",
                    area="cookies",
                    status="weak",
                    severity="medium",
                    value=raw.split(";")[0],
                    detail="; ".join(problems),
                    recommendation="Set session cookies with Secure; HttpOnly; SameSite=Lax (or Strict).",
                )
            )
        else:
            findings.append(
                Finding(
                    name=f"Cookie '{name}'",
                    area="cookies",
                    status="present",
                    severity="info",
                    detail="Secure, HttpOnly and SameSite are set",
                )
            )
    return findings, cookies
