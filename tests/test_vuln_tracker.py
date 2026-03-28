"""Tests for Vulnerability Tracker."""
import pytest
from vulnerability_management.vuln_tracker import (
    PatchGroup,
    Vulnerability,
    VulnerabilityTracker,
    VulnLayer,
    VulnSeverity,
    VulnStatus,
)


def make_vuln(
    vuln_id="V001",
    severity=VulnSeverity.HIGH,
    layer=VulnLayer.CONTAINER_IMAGE,
    status=VulnStatus.OPEN,
    fix_available=True,
) -> Vulnerability:
    return Vulnerability(
        vuln_id=vuln_id,
        title=f"CVE for {vuln_id}",
        cve=f"CVE-2024-{vuln_id}",
        layer=layer,
        severity=severity,
        affected_resource=f"resource-{vuln_id}",
        description="Test vulnerability",
        status=status,
        fix_available=fix_available,
    )


class TestVulnerability:
    def test_default_open(self):
        v = make_vuln()
        assert v.is_open is True

    def test_start_remediation(self):
        v = make_vuln()
        v.start_remediation("Update to patched image version")
        assert v.status == VulnStatus.IN_REMEDIATION
        assert v.remediation_action is not None

    def test_mark_remediated(self):
        v = make_vuln()
        v.mark_remediated()
        assert v.status == VulnStatus.REMEDIATED
        assert v.is_open is False

    def test_accept_risk(self):
        v = make_vuln()
        v.accept_risk("No exploit available, mitigating controls in place")
        assert v.status == VulnStatus.ACCEPTED
        assert "Risk Accepted" in v.remediation_action

    def test_requires_urgent_action_critical(self):
        v = make_vuln(severity=VulnSeverity.CRITICAL)
        assert v.requires_urgent_action is True

    def test_requires_urgent_action_high(self):
        v = make_vuln(severity=VulnSeverity.HIGH)
        assert v.requires_urgent_action is True

    def test_no_urgent_action_medium(self):
        v = make_vuln(severity=VulnSeverity.MEDIUM)
        assert v.requires_urgent_action is False

    def test_no_urgent_action_if_remediated(self):
        v = make_vuln(severity=VulnSeverity.CRITICAL, status=VulnStatus.REMEDIATED)
        assert v.requires_urgent_action is False


class TestPatchGroup:
    def test_open_count(self):
        pg = PatchGroup("PG001", "Container Patching", VulnLayer.CONTAINER_IMAGE)
        pg.add_vulnerability(make_vuln("V001"))
        pg.add_vulnerability(make_vuln("V002", status=VulnStatus.REMEDIATED))
        assert pg.open_count == 1

    def test_remediated_count(self):
        pg = PatchGroup("PG001", "OS Patching", VulnLayer.OS_PACKAGE)
        v1 = make_vuln("V001", status=VulnStatus.REMEDIATED)
        v2 = make_vuln("V002", status=VulnStatus.REMEDIATED)
        v3 = make_vuln("V003")
        for v in [v1, v2, v3]:
            pg.add_vulnerability(v)
        assert pg.remediated_count == 2

    def test_get_by_severity(self):
        pg = PatchGroup("PG001", "Critical Group", VulnLayer.CLOUD_MISCONFIGURATION)
        pg.add_vulnerability(make_vuln("V001", severity=VulnSeverity.CRITICAL))
        pg.add_vulnerability(make_vuln("V002", severity=VulnSeverity.HIGH))
        pg.add_vulnerability(make_vuln("V003", severity=VulnSeverity.CRITICAL))
        critical = pg.get_by_severity(VulnSeverity.CRITICAL)
        assert len(critical) == 2


class TestVulnerabilityTracker:
    def setup_method(self):
        self.tracker = VulnerabilityTracker()

    def test_register_and_get(self):
        v = make_vuln("V001")
        self.tracker.register_vulnerability(v)
        assert self.tracker.get_vulnerability("V001") is v

    def test_missing_raises(self):
        with pytest.raises(KeyError):
            self.tracker.get_vulnerability("ghost")

    def test_get_open(self):
        v1 = make_vuln("V001")
        v2 = make_vuln("V002", status=VulnStatus.REMEDIATED)
        self.tracker.register_vulnerability(v1)
        self.tracker.register_vulnerability(v2)
        assert len(self.tracker.get_open_vulns()) == 1

    def test_get_urgent(self):
        v1 = make_vuln("V001", severity=VulnSeverity.CRITICAL)
        v2 = make_vuln("V002", severity=VulnSeverity.MEDIUM)
        v3 = make_vuln("V003", severity=VulnSeverity.HIGH, status=VulnStatus.REMEDIATED)
        for v in [v1, v2, v3]:
            self.tracker.register_vulnerability(v)
        urgent = self.tracker.get_urgent_vulns()
        assert len(urgent) == 1  # only V001 (CRITICAL, open)

    def test_get_by_layer(self):
        v1 = make_vuln("V001", layer=VulnLayer.CONTAINER_IMAGE)
        v2 = make_vuln("V002", layer=VulnLayer.OS_PACKAGE)
        v3 = make_vuln("V003", layer=VulnLayer.CONTAINER_IMAGE)
        for v in [v1, v2, v3]:
            self.tracker.register_vulnerability(v)
        containers = self.tracker.get_vulns_by_layer(VulnLayer.CONTAINER_IMAGE)
        assert len(containers) == 2

    def test_get_by_severity(self):
        v1 = make_vuln("V001", severity=VulnSeverity.CRITICAL)
        v2 = make_vuln("V002", severity=VulnSeverity.HIGH)
        v3 = make_vuln("V003", severity=VulnSeverity.CRITICAL)
        for v in [v1, v2, v3]:
            self.tracker.register_vulnerability(v)
        critical = self.tracker.get_vulns_by_severity(VulnSeverity.CRITICAL)
        assert len(critical) == 2

    def test_remediation_rate_zero(self):
        self.tracker.register_vulnerability(make_vuln("V001"))
        assert self.tracker.remediation_rate_pct() == 0.0

    def test_remediation_rate_100(self):
        v = make_vuln("V001", status=VulnStatus.REMEDIATED)
        self.tracker.register_vulnerability(v)
        assert self.tracker.remediation_rate_pct() == 100.0

    def test_remediation_rate_partial(self):
        v1 = make_vuln("V001", status=VulnStatus.REMEDIATED)
        v2 = make_vuln("V002", status=VulnStatus.REMEDIATED)
        v3 = make_vuln("V003")
        v4 = make_vuln("V004")
        for v in [v1, v2, v3, v4]:
            self.tracker.register_vulnerability(v)
        assert self.tracker.remediation_rate_pct() == 50.0

    def test_create_and_get_patch_group(self):
        pg = PatchGroup("PG001", "Group A", VulnLayer.CONTAINER_IMAGE)
        self.tracker.create_patch_group(pg)
        assert self.tracker.get_patch_group("PG001") is pg

    def test_missing_patch_group_raises(self):
        with pytest.raises(KeyError):
            self.tracker.get_patch_group("ghost")

    def test_remediation_summary_structure(self):
        v1 = make_vuln("V001", severity=VulnSeverity.CRITICAL)
        v2 = make_vuln("V002", severity=VulnSeverity.HIGH, status=VulnStatus.REMEDIATED)
        self.tracker.register_vulnerability(v1)
        self.tracker.register_vulnerability(v2)
        summary = self.tracker.get_remediation_summary()
        assert summary["total_vulnerabilities"] == 2
        assert summary["open"] == 1
        assert summary["remediated"] == 1
        assert "by_layer" in summary
        assert "by_severity" in summary
        assert "remediation_rate_pct" in summary
