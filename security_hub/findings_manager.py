"""AWS Security Hub Findings Manager — centralised finding aggregation, triage, and remediation tracking."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class FindingSeverity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingStatus(Enum):
    NEW = "NEW"
    NOTIFIED = "NOTIFIED"
    SUPPRESSED = "SUPPRESSED"
    RESOLVED = "RESOLVED"


class FindingSource(Enum):
    GUARD_DUTY = "GuardDuty"
    INSPECTOR = "Inspector"
    CONFIG = "Config"
    ACCESS_ANALYZER = "AccessAnalyzer"
    MACIE = "Macie"
    SECURITY_HUB = "SecurityHub"


class FindingType(Enum):
    THREAT_DETECTION = "Threat Detection"
    VULNERABILITY = "Vulnerability"
    MISCONFIGURATION = "Misconfiguration"
    IAM_RISK = "IAM Risk"
    DATA_EXPOSURE = "Data Exposure"


@dataclass
class SecurityFinding:
    finding_id: str
    title: str
    source: FindingSource
    finding_type: FindingType
    severity: FindingSeverity
    aws_account_id: str
    resource_arn: str
    description: str
    status: FindingStatus = FindingStatus.NEW
    remediation_note: Optional[str] = None

    def resolve(self, note: str) -> None:
        self.status = FindingStatus.RESOLVED
        self.remediation_note = note

    def suppress(self, reason: str) -> None:
        self.status = FindingStatus.SUPPRESSED
        self.remediation_note = reason

    def notify(self) -> None:
        self.status = FindingStatus.NOTIFIED

    @property
    def is_active(self) -> bool:
        return self.status in (FindingStatus.NEW, FindingStatus.NOTIFIED)

    @property
    def is_critical_or_high(self) -> bool:
        return self.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)


class SecurityHubFindingsManager:
    """Manages AWS Security Hub findings from multiple sources across accounts."""

    def __init__(self) -> None:
        self._findings: dict[str, SecurityFinding] = {}

    def ingest_finding(self, finding: SecurityFinding) -> None:
        self._findings[finding.finding_id] = finding

    def get_finding(self, finding_id: str) -> SecurityFinding:
        if finding_id not in self._findings:
            raise KeyError(f"Finding {finding_id!r} not found")
        return self._findings[finding_id]

    def get_active_findings(self) -> list[SecurityFinding]:
        return [f for f in self._findings.values() if f.is_active]

    def get_findings_by_severity(self, severity: FindingSeverity) -> list[SecurityFinding]:
        return [f for f in self._findings.values() if f.severity == severity]

    def get_findings_by_source(self, source: FindingSource) -> list[SecurityFinding]:
        return [f for f in self._findings.values() if f.source == source]

    def get_findings_by_account(self, account_id: str) -> list[SecurityFinding]:
        return [f for f in self._findings.values() if f.aws_account_id == account_id]

    def get_critical_active(self) -> list[SecurityFinding]:
        return [f for f in self.get_active_findings() if f.is_critical_or_high]

    def get_mean_time_to_resolve_days(self) -> Optional[float]:
        """Placeholder for MTTR metric (would use timestamps in production)."""
        resolved = [f for f in self._findings.values() if f.status == FindingStatus.RESOLVED]
        return len(resolved)  # Simplified: returns count of resolved findings

    def get_findings_summary(self) -> dict:
        total = len(self._findings)
        active = len(self.get_active_findings())
        resolved = sum(1 for f in self._findings.values() if f.status == FindingStatus.RESOLVED)
        suppressed = sum(1 for f in self._findings.values() if f.status == FindingStatus.SUPPRESSED)
        by_severity = {s.value: len(self.get_findings_by_severity(s)) for s in FindingSeverity}
        by_source = {s.value: len(self.get_findings_by_source(s)) for s in FindingSource}
        return {
            "total_findings": total,
            "active": active,
            "resolved": resolved,
            "suppressed": suppressed,
            "critical_active": len(self.get_critical_active()),
            "by_severity": by_severity,
            "by_source": by_source,
        }
