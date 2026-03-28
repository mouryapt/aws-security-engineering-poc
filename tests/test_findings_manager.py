"""Tests for Security Hub Findings Manager."""
import pytest
from security_hub.findings_manager import (
    FindingSeverity,
    FindingSource,
    FindingStatus,
    FindingType,
    SecurityFinding,
    SecurityHubFindingsManager,
)


def make_finding(
    finding_id="F001",
    severity=FindingSeverity.HIGH,
    source=FindingSource.GUARD_DUTY,
    status=FindingStatus.NEW,
    account="123456789012",
) -> SecurityFinding:
    return SecurityFinding(
        finding_id=finding_id,
        title=f"Finding {finding_id}",
        source=source,
        finding_type=FindingType.THREAT_DETECTION,
        severity=severity,
        aws_account_id=account,
        resource_arn=f"arn:aws:ec2:eu-west-1:{account}:instance/i-001",
        description="Test finding",
        status=status,
    )


class TestSecurityFinding:
    def test_default_status_new(self):
        f = make_finding()
        assert f.status == FindingStatus.NEW

    def test_resolve(self):
        f = make_finding()
        f.resolve("Patched the instance")
        assert f.status == FindingStatus.RESOLVED
        assert f.remediation_note == "Patched the instance"

    def test_suppress(self):
        f = make_finding()
        f.suppress("False positive — test environment")
        assert f.status == FindingStatus.SUPPRESSED

    def test_notify(self):
        f = make_finding()
        f.notify()
        assert f.status == FindingStatus.NOTIFIED

    def test_is_active_new(self):
        f = make_finding()
        assert f.is_active is True

    def test_is_active_notified(self):
        f = make_finding(status=FindingStatus.NOTIFIED)
        assert f.is_active is True

    def test_not_active_resolved(self):
        f = make_finding(status=FindingStatus.RESOLVED)
        assert f.is_active is False

    def test_not_active_suppressed(self):
        f = make_finding(status=FindingStatus.SUPPRESSED)
        assert f.is_active is False

    def test_critical_is_critical_or_high(self):
        f = make_finding(severity=FindingSeverity.CRITICAL)
        assert f.is_critical_or_high is True

    def test_high_is_critical_or_high(self):
        f = make_finding(severity=FindingSeverity.HIGH)
        assert f.is_critical_or_high is True

    def test_medium_not_critical_or_high(self):
        f = make_finding(severity=FindingSeverity.MEDIUM)
        assert f.is_critical_or_high is False


class TestSecurityHubFindingsManager:
    def setup_method(self):
        self.mgr = SecurityHubFindingsManager()

    def test_ingest_and_get(self):
        f = make_finding("F001")
        self.mgr.ingest_finding(f)
        assert self.mgr.get_finding("F001") is f

    def test_missing_raises(self):
        with pytest.raises(KeyError):
            self.mgr.get_finding("ghost")

    def test_get_active_findings(self):
        f1 = make_finding("F001", status=FindingStatus.NEW)
        f2 = make_finding("F002", status=FindingStatus.RESOLVED)
        f3 = make_finding("F003", status=FindingStatus.NOTIFIED)
        for f in [f1, f2, f3]:
            self.mgr.ingest_finding(f)
        active = self.mgr.get_active_findings()
        assert len(active) == 2

    def test_get_by_severity(self):
        f1 = make_finding("F001", severity=FindingSeverity.CRITICAL)
        f2 = make_finding("F002", severity=FindingSeverity.HIGH)
        f3 = make_finding("F003", severity=FindingSeverity.CRITICAL)
        for f in [f1, f2, f3]:
            self.mgr.ingest_finding(f)
        critical = self.mgr.get_findings_by_severity(FindingSeverity.CRITICAL)
        assert len(critical) == 2

    def test_get_by_source(self):
        f1 = make_finding("F001", source=FindingSource.GUARD_DUTY)
        f2 = make_finding("F002", source=FindingSource.INSPECTOR)
        f3 = make_finding("F003", source=FindingSource.GUARD_DUTY)
        for f in [f1, f2, f3]:
            self.mgr.ingest_finding(f)
        gd = self.mgr.get_findings_by_source(FindingSource.GUARD_DUTY)
        assert len(gd) == 2

    def test_get_by_account(self):
        f1 = make_finding("F001", account="111111111111")
        f2 = make_finding("F002", account="222222222222")
        f3 = make_finding("F003", account="111111111111")
        for f in [f1, f2, f3]:
            self.mgr.ingest_finding(f)
        acc1 = self.mgr.get_findings_by_account("111111111111")
        assert len(acc1) == 2

    def test_get_critical_active(self):
        f1 = make_finding("F001", severity=FindingSeverity.CRITICAL)
        f2 = make_finding("F002", severity=FindingSeverity.HIGH)
        f3 = make_finding("F003", severity=FindingSeverity.CRITICAL, status=FindingStatus.RESOLVED)
        for f in [f1, f2, f3]:
            self.mgr.ingest_finding(f)
        critical_active = self.mgr.get_critical_active()
        assert len(critical_active) == 2  # F001 (CRITICAL) and F002 (HIGH) are both active

    def test_findings_summary_structure(self):
        f1 = make_finding("F001", severity=FindingSeverity.CRITICAL)
        f2 = make_finding("F002", severity=FindingSeverity.HIGH, status=FindingStatus.RESOLVED)
        for f in [f1, f2]:
            self.mgr.ingest_finding(f)
        summary = self.mgr.get_findings_summary()
        assert summary["total_findings"] == 2
        assert summary["active"] == 1
        assert summary["resolved"] == 1
        assert "by_severity" in summary
        assert "by_source" in summary

    def test_summary_critical_active_count(self):
        for i in range(3):
            f = make_finding(f"F{i}", severity=FindingSeverity.CRITICAL)
            self.mgr.ingest_finding(f)
        summary = self.mgr.get_findings_summary()
        assert summary["critical_active"] == 3
