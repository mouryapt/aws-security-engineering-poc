"""Tests for DevSecOps Pipeline Security Gate."""
import pytest
from pipeline_security.security_gate import (
    DevSecOpsPipeline,
    GateDecision,
    PipelineStage,
    ScanResult,
    ScanTool,
    ScanType,
    SecurityGatePolicy,
    SeverityThreshold,
)


def make_scan(
    scan_id="S001",
    scan_type=ScanType.CONTAINER_IMAGE,
    tool=ScanTool.TRIVY,
    critical=0,
    high=0,
    medium=0,
    low=0,
) -> ScanResult:
    return ScanResult(
        scan_id=scan_id,
        scan_type=scan_type,
        tool=tool,
        target="test-image:latest",
        critical_count=critical,
        high_count=high,
        medium_count=medium,
        low_count=low,
    )


def make_policy(
    policy_id="P001",
    threshold=SeverityThreshold.CRITICAL_HIGH,
) -> SecurityGatePolicy:
    return SecurityGatePolicy(
        policy_id=policy_id,
        name=f"Policy {policy_id}",
        scan_types=[ScanType.CONTAINER_IMAGE, ScanType.IAC_SECURITY],
        blocking_threshold=threshold,
    )


class TestScanResult:
    def test_total_findings(self):
        s = make_scan(critical=1, high=2, medium=3, low=4)
        assert s.total_findings == 10

    def test_has_critical(self):
        s = make_scan(critical=1)
        assert s.has_critical is True

    def test_no_critical(self):
        s = make_scan(high=1)
        assert s.has_critical is False

    def test_has_high_or_above_critical(self):
        s = make_scan(critical=1)
        assert s.has_high_or_above is True

    def test_has_high_or_above_high(self):
        s = make_scan(high=1)
        assert s.has_high_or_above is True

    def test_no_high_or_above(self):
        s = make_scan(medium=1)
        assert s.has_high_or_above is False


class TestSecurityGatePolicy:
    def test_fail_on_critical_only_threshold_with_critical(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_ONLY)
        scan = make_scan(critical=1)
        assert policy.evaluate(scan) == GateDecision.FAIL

    def test_pass_on_critical_only_threshold_with_high(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_ONLY)
        scan = make_scan(high=1)
        assert policy.evaluate(scan) in (GateDecision.PASS, GateDecision.WARN)

    def test_fail_on_critical_high_threshold_with_high(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        scan = make_scan(high=1)
        assert policy.evaluate(scan) == GateDecision.FAIL

    def test_fail_on_critical_high_threshold_with_critical(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        scan = make_scan(critical=1)
        assert policy.evaluate(scan) == GateDecision.FAIL

    def test_warn_on_medium_with_critical_high_threshold(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        scan = make_scan(medium=1)
        assert policy.evaluate(scan) == GateDecision.WARN

    def test_pass_clean_scan(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        scan = make_scan()
        assert policy.evaluate(scan) == GateDecision.PASS

    def test_fail_all_findings_threshold_on_medium(self):
        policy = make_policy(threshold=SeverityThreshold.ALL_FINDINGS)
        scan = make_scan(medium=1)
        assert policy.evaluate(scan) == GateDecision.FAIL


class TestPipelineStage:
    def test_evaluate_gate_pass_no_policy(self):
        stage = PipelineStage("ST001", "Build")
        stage.add_scan(make_scan(critical=1))
        assert stage.evaluate_gate() == GateDecision.PASS  # no policy = pass

    def test_evaluate_gate_fail_with_policy(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        stage = PipelineStage("ST001", "Security Scan", policy=policy)
        stage.add_scan(make_scan(critical=2, high=1))
        assert stage.evaluate_gate() == GateDecision.FAIL

    def test_evaluate_gate_pass_clean(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        stage = PipelineStage("ST001", "Security Scan", policy=policy)
        stage.add_scan(make_scan())
        assert stage.evaluate_gate() == GateDecision.PASS

    def test_evaluate_gate_warn_on_medium(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        stage = PipelineStage("ST001", "Security Scan", policy=policy)
        stage.add_scan(make_scan(medium=3))
        assert stage.evaluate_gate() == GateDecision.WARN

    def test_total_critical(self):
        stage = PipelineStage("ST001", "Scan")
        stage.add_scan(make_scan("S001", critical=2))
        stage.add_scan(make_scan("S002", critical=1))
        assert stage.total_critical == 3

    def test_total_high(self):
        stage = PipelineStage("ST001", "Scan")
        stage.add_scan(make_scan("S001", high=2))
        stage.add_scan(make_scan("S002", high=3))
        assert stage.total_high == 5


class TestDevSecOpsPipeline:
    def setup_method(self):
        self.pipeline = DevSecOpsPipeline("PL001", "Main CI Pipeline")

    def test_add_and_get_stage(self):
        stage = PipelineStage("ST001", "Build")
        self.pipeline.add_stage(stage)
        assert self.pipeline.get_stage("ST001") is stage

    def test_missing_stage_raises(self):
        with pytest.raises(KeyError):
            self.pipeline.get_stage("ghost")

    def test_pipeline_passes_all_clean(self):
        policy = make_policy()
        st1 = PipelineStage("ST001", "Container Scan", policy=policy)
        st1.add_scan(make_scan())
        st2 = PipelineStage("ST002", "IaC Scan", policy=policy)
        st2.add_scan(make_scan("S002"))
        self.pipeline.add_stage(st1)
        self.pipeline.add_stage(st2)
        assert self.pipeline.pipeline_passes is True

    def test_pipeline_blocked_on_critical(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        st = PipelineStage("ST001", "Container Scan", policy=policy)
        st.add_scan(make_scan(critical=1))
        self.pipeline.add_stage(st)
        assert self.pipeline.has_any_failure is True
        assert self.pipeline.pipeline_passes is False

    def test_get_blocked_stages(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        st1 = PipelineStage("ST001", "Blocked Stage", policy=policy)
        st1.add_scan(make_scan(high=1))
        st2 = PipelineStage("ST002", "Clean Stage", policy=policy)
        st2.add_scan(make_scan())
        self.pipeline.add_stage(st1)
        self.pipeline.add_stage(st2)
        blocked = self.pipeline.get_blocked_stages()
        assert len(blocked) == 1
        assert blocked[0].stage_id == "ST001"

    def test_run_pipeline_gates_returns_all(self):
        st1 = PipelineStage("ST001", "S1")
        st2 = PipelineStage("ST002", "S2")
        self.pipeline.add_stage(st1)
        self.pipeline.add_stage(st2)
        gates = self.pipeline.run_pipeline_gates()
        assert "ST001" in gates
        assert "ST002" in gates

    def test_pipeline_security_summary_structure(self):
        policy = make_policy()
        st = PipelineStage("ST001", "Scan", policy=policy)
        st.add_scan(make_scan(critical=1))
        self.pipeline.add_stage(st)
        summary = self.pipeline.get_pipeline_security_summary()
        assert summary["pipeline_id"] == "PL001"
        assert "stages_failed" in summary
        assert "total_critical_findings" in summary
        assert "pipeline_status" in summary

    def test_pipeline_status_blocked(self):
        policy = make_policy(threshold=SeverityThreshold.CRITICAL_HIGH)
        st = PipelineStage("ST001", "Scan", policy=policy)
        st.add_scan(make_scan(critical=1))
        self.pipeline.add_stage(st)
        summary = self.pipeline.get_pipeline_security_summary()
        assert summary["pipeline_status"] == "Blocked"

    def test_pipeline_status_clean(self):
        policy = make_policy()
        st = PipelineStage("ST001", "Scan", policy=policy)
        st.add_scan(make_scan())
        self.pipeline.add_stage(st)
        summary = self.pipeline.get_pipeline_security_summary()
        assert summary["pipeline_status"] == "Clean"
