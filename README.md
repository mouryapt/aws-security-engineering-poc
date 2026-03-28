# AWS Security Engineering POC

Python implementation demonstrating AWS Security Engineer capabilities:
Security Hub findings management, vulnerability tracking and remediation workflow,
and DevSecOps CI/CD pipeline security gate enforcement.

Built to mirror the AWS security engineering capabilities required for InvitISE's
AWS Security Engineer role — hands-on security tooling (GuardDuty, Inspector, Security Hub),
vulnerability remediation across all layers, and shift-left DevSecOps pipeline guardrails.

## Modules

| Module | AWS Equivalent | Capabilities |
|--------|---------------|--------------|
| `security_hub/findings_manager.py` | AWS Security Hub | Multi-source finding ingestion (GuardDuty/Inspector/Config/AccessAnalyzer), triage lifecycle, cross-account aggregation, findings summary |
| `vulnerability_management/vuln_tracker.py` | AWS Inspector | Vulnerability registration across OS/container/library/serverless/IaC layers, remediation workflow, patch group management, rate tracking |
| `pipeline_security/security_gate.py` | DevSecOps CI/CD | Scan result modelling (Trivy/Checkov/Snyk/OPA), severity-threshold gate policies, pipeline stage evaluation, blocked stage detection |

## Quick Start

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Test Coverage

```
tests/test_findings_manager.py   — 20 tests (SecurityFinding, SecurityHubFindingsManager)
tests/test_vuln_tracker.py       — 25 tests (Vulnerability, PatchGroup, VulnerabilityTracker)
tests/test_pipeline_security.py  — 26 tests (ScanResult, SecurityGatePolicy, PipelineStage, DevSecOpsPipeline)
```

## Key Patterns

### Security Hub Findings Management
```python
from security_hub.findings_manager import SecurityHubFindingsManager, SecurityFinding, FindingSeverity, FindingSource, FindingType, FindingStatus

mgr = SecurityHubFindingsManager()
mgr.ingest_finding(SecurityFinding("F001", "Unencrypted S3 Bucket", FindingSource.CONFIG,
    FindingType.MISCONFIGURATION, FindingSeverity.HIGH, "123456789012",
    "arn:aws:s3:::my-bucket", "S3 bucket lacks SSE-KMS encryption"))

critical = mgr.get_critical_active()   # HIGH and CRITICAL active findings
mgr.get_finding("F001").resolve("Enabled SSE-KMS on all S3 buckets")
print(mgr.get_findings_summary())      # total_findings: 1, active: 0, resolved: 1
```

### Vulnerability Remediation Tracking
```python
from vulnerability_management.vuln_tracker import VulnerabilityTracker, Vulnerability, VulnSeverity, VulnLayer

tracker = VulnerabilityTracker()
tracker.register_vulnerability(Vulnerability("V001", "Log4Shell", "CVE-2021-44228",
    VulnLayer.LIBRARY_DEPENDENCY, VulnSeverity.CRITICAL, "app-service", "JNDI injection"))

urgent = tracker.get_urgent_vulns()    # All CRITICAL/HIGH open vulns
tracker.get_vulnerability("V001").start_remediation("Update log4j to 2.17.1")
tracker.get_vulnerability("V001").mark_remediated()
print(tracker.remediation_rate_pct())  # 100.0
```

### DevSecOps Pipeline Security Gate
```python
from pipeline_security.security_gate import DevSecOpsPipeline, PipelineStage, ScanResult, SecurityGatePolicy, ScanType, ScanTool, SeverityThreshold

pipeline = DevSecOpsPipeline("PL001", "Main CI/CD Pipeline")
policy = SecurityGatePolicy("P001", "Security Gate", [ScanType.CONTAINER_IMAGE], SeverityThreshold.CRITICAL_HIGH)
stage = PipelineStage("ST001", "Container Security Scan", policy=policy)
stage.add_scan(ScanResult("S001", ScanType.CONTAINER_IMAGE, ScanTool.TRIVY, "app:latest", critical=1))
pipeline.add_stage(stage)

print(pipeline.pipeline_passes)        # False — critical finding blocks deployment
print(pipeline.get_blocked_stages())   # [PipelineStage("ST001")]
```
