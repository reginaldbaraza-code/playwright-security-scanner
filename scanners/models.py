"""
Security scanner data models.

Defines the output format for all scanners:
- Finding: A single security issue identified
- Severity: Finding severity levels
- ScanResult: Collection of findings from a scanner run
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Finding severity levels aligned with OWASP risk rating."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class FindingCategory(Enum):
    """Scanner categories."""

    HEADERS = "Security Headers"
    COOKIES = "Cookie Security"
    REDIRECTS = "Open Redirects"
    FORMS = "Form Security"
    INFO_LEAK = "Information Disclosure"
    TLS = "TLS/HTTPS"


@dataclass
class Finding:
    """A single security finding from a scanner."""

    title: str
    description: str
    severity: Severity
    category: FindingCategory
    url: str = ""
    evidence: str = ""
    remediation: str = ""
    owasp_ref: str = ""
    cwe: str = ""

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "category": self.category.value,
            "url": self.url,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "owasp_ref": self.owasp_ref,
            "cwe": self.cwe,
        }


@dataclass
class ScanResult:
    """Aggregate result from a scanner run."""

    scanner_name: str
    target_url: str
    findings: list[Finding] = field(default_factory=list)
    timestamp: str = ""
    duration_seconds: float = 0.0

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.utcnow().isoformat()

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    def has_issues(self) -> bool:
        return any(
            f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
            for f in self.findings
        )

    def summary(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "scanner": self.scanner_name,
            "target": self.target_url,
            "total": self.finding_count,
            "by_severity": counts,
        }
