"""Shared result types: one finding, one audit, one score."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITY_WEIGHTS = {"high": 25, "medium": 12, "low": 5, "info": 0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
GRADE_STEPS = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]


@dataclass
class Finding:
    """One check result."""

    name: str
    status: str  # present | missing | weak
    severity: str  # high | medium | low | info
    detail: str
    value: Optional[str] = None
    recommendation: Optional[str] = None
    area: str = "headers"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "area": self.area,
            "status": self.status,
            "severity": self.severity,
            "detail": self.detail,
            "value": self.value,
            "recommendation": self.recommendation,
        }


@dataclass
class Audit:
    """Everything the auditor learned about one URL."""

    target: str
    final_url: str = ""
    status_code: int = 0
    reason: str = ""
    score: int = 0
    grade: str = "F"
    findings: List[Finding] = field(default_factory=list)
    tls: Optional[Dict[str, Any]] = None
    redirects: List[Dict[str, Any]] = field(default_factory=list)
    banners: Dict[str, str] = field(default_factory=dict)
    cookies: List[Dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0
    error: Optional[str] = None

    def counts(self) -> Dict[str, int]:
        counts = {severity: 0 for severity in SEVERITY_WEIGHTS}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def of_severity(self, severity: str) -> List[Finding]:
        return [finding for finding in self.findings if finding.severity == severity]

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.area, item.name),
        )

    @property
    def ok(self) -> bool:
        return self.error is None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "reason": self.reason,
            "grade": self.grade,
            "score": self.score,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "counts": self.counts(),
            "tls": self.tls,
            "redirects": self.redirects,
            "banners": self.banners,
            "cookies": self.cookies,
            "findings": [finding.to_dict() for finding in self.sorted_findings()],
            "error": self.error,
        }


def score_findings(findings: List[Finding]) -> tuple:
    """Turn findings into a 0-100 score and an A-F grade."""
    score = 100
    for finding in findings:
        if finding.status == "present":
            continue
        score -= SEVERITY_WEIGHTS.get(finding.severity, 0)
    score = max(0, min(100, score))
    for threshold, grade in GRADE_STEPS:
        if score >= threshold:
            return score, grade
    return score, "F"
