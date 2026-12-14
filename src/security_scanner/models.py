from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]

    @property
    def sarif_level(self) -> str:
        return {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}[self.value]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str  # sast | secrets | dast | deps | system
    message: str
    remediation: str
    file: str = ""
    line: int = 0
    evidence: str = ""
    unverified: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.category, f.file, f.line))
