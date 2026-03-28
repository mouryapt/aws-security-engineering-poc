"""DevSecOps Pipeline Security Gate — shift-left scanning controls for CI/CD pipelines."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ScanType(Enum):
    CONTAINER_IMAGE = "Container Image Scan"
    IAC_SECURITY = "IaC Security Scan"
    DEPENDENCY_SCAN = "Dependency Vulnerability Scan"
    SAST = "SAST"
    SECRET_DETECTION = "Secret Detection"
    POLICY_AS_CODE = "Policy-as-Code"


class ScanTool(Enum):
    TRIVY = "Trivy"
    CHECKOV = "Checkov"
    TFSEC = "tfsec"
    SNYK = "Snyk"
    DEPENDABOT = "Dependabot"
    OPA = "OPA/Conftest"
    SEMGREP = "Semgrep"
    GITLEAKS = "Gitleaks"


class GateDecision(Enum):
    PASS = "Pass"
    FAIL = "Fail"
    WARN = "Warn"


class SeverityThreshold(Enum):
    CRITICAL_ONLY = "Critical only"
    CRITICAL_HIGH = "Critical and High"
    ALL_FINDINGS = "All findings"


@dataclass
class ScanResult:
    scan_id: str
    scan_type: ScanType
    tool: ScanTool
    target: str
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    passed: bool = True
    details: list[str] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return self.critical_count + self.high_count + self.medium_count + self.low_count

    @property
    def has_critical(self) -> bool:
        return self.critical_count > 0

    @property
    def has_high_or_above(self) -> bool:
        return self.critical_count > 0 or self.high_count > 0


@dataclass
class SecurityGatePolicy:
    policy_id: str
    name: str
    scan_types: list[ScanType]
    blocking_threshold: SeverityThreshold
    fail_on_secret: bool = True

    def evaluate(self, scan_result: ScanResult) -> GateDecision:
        if self.blocking_threshold == SeverityThreshold.CRITICAL_ONLY:
            if scan_result.has_critical:
                return GateDecision.FAIL
        elif self.blocking_threshold == SeverityThreshold.CRITICAL_HIGH:
            if scan_result.has_high_or_above:
                return GateDecision.FAIL
        elif self.blocking_threshold == SeverityThreshold.ALL_FINDINGS:
            if scan_result.total_findings > 0:
                return GateDecision.FAIL
        if scan_result.medium_count > 0:
            return GateDecision.WARN
        return GateDecision.PASS


@dataclass
class PipelineStage:
    stage_id: str
    name: str
    scans: list[ScanResult] = field(default_factory=list)
    policy: Optional[SecurityGatePolicy] = None

    def add_scan(self, scan: ScanResult) -> None:
        self.scans.append(scan)

    def evaluate_gate(self) -> GateDecision:
        if not self.policy or not self.scans:
            return GateDecision.PASS
        decisions = [self.policy.evaluate(s) for s in self.scans]
        if GateDecision.FAIL in decisions:
            return GateDecision.FAIL
        if GateDecision.WARN in decisions:
            return GateDecision.WARN
        return GateDecision.PASS

    @property
    def total_critical(self) -> int:
        return sum(s.critical_count for s in self.scans)

    @property
    def total_high(self) -> int:
        return sum(s.high_count for s in self.scans)


class DevSecOpsPipeline:
    """Models a DevSecOps CI/CD pipeline with security gate enforcement."""

    def __init__(self, pipeline_id: str, name: str) -> None:
        self.pipeline_id = pipeline_id
        self.name = name
        self._stages: dict[str, PipelineStage] = {}

    def add_stage(self, stage: PipelineStage) -> None:
        self._stages[stage.stage_id] = stage

    def get_stage(self, stage_id: str) -> PipelineStage:
        if stage_id not in self._stages:
            raise KeyError(f"Stage {stage_id!r} not found")
        return self._stages[stage_id]

    def run_pipeline_gates(self) -> dict[str, GateDecision]:
        return {sid: stage.evaluate_gate() for sid, stage in self._stages.items()}

    @property
    def pipeline_passes(self) -> bool:
        return all(d != GateDecision.FAIL for d in self.run_pipeline_gates().values())

    @property
    def has_any_failure(self) -> bool:
        return GateDecision.FAIL in self.run_pipeline_gates().values()

    def get_blocked_stages(self) -> list[PipelineStage]:
        return [self._stages[sid] for sid, dec in self.run_pipeline_gates().items()
                if dec == GateDecision.FAIL]

    def get_pipeline_security_summary(self) -> dict:
        gate_results = self.run_pipeline_gates()
        pass_count = sum(1 for d in gate_results.values() if d == GateDecision.PASS)
        fail_count = sum(1 for d in gate_results.values() if d == GateDecision.FAIL)
        warn_count = sum(1 for d in gate_results.values() if d == GateDecision.WARN)
        all_scans = [s for stage in self._stages.values() for s in stage.scans]
        return {
            "pipeline_id": self.pipeline_id,
            "total_stages": len(self._stages),
            "stages_passed": pass_count,
            "stages_failed": fail_count,
            "stages_warned": warn_count,
            "total_scans": len(all_scans),
            "total_critical_findings": sum(s.critical_count for s in all_scans),
            "total_high_findings": sum(s.high_count for s in all_scans),
            "pipeline_status": "Blocked" if fail_count else "Passed with Warnings" if warn_count else "Clean",
        }
