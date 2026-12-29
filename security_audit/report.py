"""Rendering: a terminal report a human can act on, and stable JSON."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from .core_types import Audit, Finding

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
CYAN = "\033[36m"
GREY = "\033[90m"

SEVERITY_COLOR = {"high": RED, "medium": YELLOW, "low": CYAN, "info": GREY}
GRADE_COLOR = {"A": GREEN, "B": GREEN, "C": YELLOW, "D": YELLOW, "F": RED}
STATUS_LABEL = {"present": "OK  ", "missing": "FAIL", "weak": "WEAK"}

AREA_TITLES = {
    "headers": "Security headers",
    "tls": "TLS",
    "redirects": "Redirects",
    "leaks": "Information leaks",
    "cookies": "Cookies",
    "http": "Response",
}


class _Pen:
    """Tiny colour helper that can be switched off for pipes and files."""

    def __init__(self, color: bool):
        self.color = color

    def __call__(self, text: str, *codes: str) -> str:
        if not self.color or not codes:
            return text
        return "".join(codes) + text + RESET


def _short(value: str, limit: int = 64) -> str:
    value = " ".join(str(value).split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _finding_line(finding: Finding, pen: _Pen) -> List[str]:
    label = STATUS_LABEL.get(finding.status, finding.status.upper())
    if finding.status == "missing" and finding.severity == "low":
        label = "NOTE"
    colour = SEVERITY_COLOR.get(finding.severity, "")
    tail = _short(finding.value) if finding.value else ""
    head = f"  {pen(label, colour, BOLD)}  {finding.name:<30} {pen(tail, DIM)}"
    lines = [head.rstrip(), f"        {finding.detail}"]
    if finding.recommendation and finding.status != "present":
        lines.append(f"        {pen('fix: ' + finding.recommendation, CYAN)}")
    return lines


def render(audit: Audit, color: bool = True, width: int = 88) -> str:
    """Render one audit as text for the terminal."""
    pen = _Pen(color)
    rule = pen("─" * width, GREY)
    lines: List[str] = []

    lines.append(pen(f"Security audit  {audit.target}", BOLD))
    if audit.error:
        lines.append(f"  {pen('ERROR', RED, BOLD)}  {audit.error}")
        return "\n".join(lines)

    counts = audit.counts()
    summary = "  ".join(
        f"{pen(str(counts[severity]), SEVERITY_COLOR[severity])} {severity}"
        for severity in ("high", "medium", "low", "info")
        if counts[severity]
    )
    lines.append(
        f"  final URL  {audit.final_url}  ({audit.status_code} {audit.reason}, {audit.elapsed_ms:.0f} ms)"
    )
    lines.append(
        f"  grade      {pen(audit.grade, GRADE_COLOR.get(audit.grade, ''), BOLD)}   "
        f"score {audit.score}/100   {summary}"
    )
    lines.append(rule)

    grouped: Dict[str, List[Finding]] = {}
    for finding in audit.sorted_findings():
        grouped.setdefault(finding.area, []).append(finding)

    for area in ("headers", "tls", "redirects", "cookies", "leaks"):
        findings = grouped.get(area)
        if not findings:
            continue
        lines.append(pen(AREA_TITLES.get(area, area.title()), BOLD))
        for finding in findings:
            lines.extend(_finding_line(finding, pen))
        lines.append("")

    if audit.tls:
        lines.append(pen("Certificate", BOLD))
        issuer = audit.tls.get("issuer") or {}
        lines.append(f"  issuer    {issuer.get('organizationName') or issuer.get('commonName') or 'unknown'}")
        if audit.tls.get("not_before"):
            lines.append(
                f"  valid     {audit.tls.get('not_before')} -> {audit.tls.get('not_after')}"
                + (f"  ({audit.tls['days_remaining']} days left)" if audit.tls.get("days_remaining") is not None else "")
            )
        if audit.tls.get("protocol"):
            bits = f" ({audit.tls['key_bits']} bits)" if audit.tls.get("key_bits") else ""
            lines.append(f"  protocol  {audit.tls['protocol']} / {audit.tls.get('cipher')}{bits}")
        if audit.tls.get("san"):
            lines.append(f"  names     {_short(', '.join(audit.tls['san'][:4]), 70)}")
        lines.append("")

    fixes = [finding for finding in audit.sorted_findings() if finding.severity in {"high", "medium"} and finding.recommendation]
    if fixes:
        lines.append(pen("Fix first", BOLD))
        for index, finding in enumerate(fixes[:5], 1):
            lines.append(f"  {index}. {finding.name}: {finding.recommendation}")
        lines.append("")

    return "\n".join(lines).rstrip()


def to_json(audits: List[Audit]) -> str:
    """JSON for one or many audits (a list stays a list)."""
    payload: Any = [audit.to_dict() for audit in audits]
    if len(audits) == 1:
        payload = audits[0].to_dict()
    return json.dumps(payload, indent=2, ensure_ascii=False)


def summary_table(audits: List[Audit]) -> str:
    """One line per URL, for batch runs."""
    lines = [f"{'grade':<6}{'score':<7}{'high':<6}{'med':<5}{'low':<5}url"]
    for audit in audits:
        if audit.error:
            lines.append(f"{'-':<6}{'-':<7}{'-':<6}{'-':<5}{'-':<5}{audit.target}  ({audit.error})")
            continue
        counts = audit.counts()
        lines.append(
            f"{audit.grade:<6}{audit.score:<7}{counts['high']:<6}{counts['medium']:<5}{counts['low']:<5}{audit.final_url}"
        )
    return "\n".join(lines)
