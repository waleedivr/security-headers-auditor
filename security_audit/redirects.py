"""Redirect chain analysis.

The interesting cases are a site that never upgrades to HTTPS, a redirect
that downgrades to plain HTTP somewhere in the middle, and a chain long
enough to hide where it ends.
"""

from __future__ import annotations

import urllib.parse
from typing import Dict, List

from .core_types import Finding


def _host(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or ""


def analyze_redirects(hops: List[Dict[str, object]], requested_url: str, final_url: str) -> List[Finding]:
    findings: List[Finding] = []
    requested_scheme = urllib.parse.urlsplit(requested_url).scheme
    final_scheme = urllib.parse.urlsplit(final_url).scheme

    if requested_scheme == "http" and final_scheme == "https":
        findings.append(
            Finding(
                name="HTTPS upgrade",
                area="redirects",
                status="present",
                severity="info",
                detail=f"plain HTTP is redirected to HTTPS in {len(hops)} hop(s)",
            )
        )
    elif final_scheme == "http":
        findings.append(
            Finding(
                name="HTTPS upgrade",
                area="redirects",
                status="missing",
                severity="high",
                detail="the site is served over plain HTTP, so every request can be read and modified in transit",
                recommendation="Serve HTTPS only and redirect all HTTP traffic to it.",
            )
        )

    for hop in hops:
        source = str(hop.get("url") or "")
        target = str(hop.get("location") or "")
        source_scheme = urllib.parse.urlsplit(source).scheme
        target_scheme = urllib.parse.urlsplit(target).scheme
        if source_scheme == "https" and target_scheme == "http":
            findings.append(
                Finding(
                    name="Redirect downgrade",
                    area="redirects",
                    status="weak",
                    severity="high",
                    detail=f"{source} redirects down to plain HTTP: {target}",
                    recommendation="Never redirect from HTTPS to HTTP; fix the target to HTTPS.",
                )
            )
        if _host(source) and _host(target) and _host(source) != _host(target):
            findings.append(
                Finding(
                    name="Cross-host redirect",
                    area="redirects",
                    status="weak",
                    severity="low",
                    detail=f"{source} redirects to a different host: {_host(target)}",
                    recommendation="Confirm the target is intentional; unrelated destinations can be used for open redirects.",
                )
            )

    if len(hops) > 3:
        findings.append(
            Finding(
                name="Redirect chain",
                area="redirects",
                status="weak",
                severity="medium",
                detail=f"{len(hops)} redirects before the final page, which slows every first visit",
                recommendation="Collapse the chain to at most one redirect.",
            )
        )
    elif hops:
        findings.append(
            Finding(
                name="Redirect chain",
                area="redirects",
                status="present",
                severity="info",
                detail=f"{len(hops)} redirect(s) to the final URL",
            )
        )
    return findings
