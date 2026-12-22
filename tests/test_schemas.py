"""Tests for canonical Finding and ScanReport schemas."""

import pytest
from pydantic import ValidationError

from sec_review.schemas import Confidence, Finding, ScanReport, Severity
from sec_review.schemas.findings import MAX_SNIPPET_LENGTH


def test_valid_finding_creation() -> None:
    finding = Finding(
        rule_id="PY-SINK-001",
        title="Use of eval() on untrusted input",
        severity=Severity.HIGH,
        cwe_id="CWE-95",
        file_path="app/routes.py",
        start_line=12,
        end_line=12,
        snippet="eval(user_expr)",
        remediation="Use ast.literal_eval() for literals or avoid dynamic evaluation.",
    )
    assert finding.confidence == Confidence.HIGH
    assert finding.cwe_id == "CWE-95"


def test_finding_rejects_inverted_line_range() -> None:
    with pytest.raises(ValidationError, match="end_line"):
        Finding(
            rule_id="PY-SINK-001",
            title="Invalid line range",
            severity=Severity.MEDIUM,
            file_path="app/routes.py",
            start_line=20,
            end_line=10,
            remediation="Fix line range.",
        )


def test_finding_rejects_malformed_cwe_id() -> None:
    with pytest.raises(ValidationError):
        Finding(
            rule_id="PY-SINK-001",
            title="Bad CWE format",
            severity=Severity.LOW,
            cwe_id="95",
            file_path="app/routes.py",
            start_line=1,
            end_line=1,
            remediation="Use CWE-95 format.",
        )


def test_scan_report_computed_summary() -> None:
    findings = [
        Finding(
            rule_id="SEC-001",
            title="Hardcoded API key",
            severity=Severity.CRITICAL,
            file_path="config.py",
            start_line=3,
            end_line=3,
            snippet="API_KEY = 'sk-***'",
            remediation="Load secrets from environment variables.",
        ),
        Finding(
            rule_id="PY-SINK-002",
            title="Subprocess with shell=True",
            severity=Severity.HIGH,
            cwe_id="CWE-78",
            file_path="runner.py",
            start_line=8,
            end_line=9,
            remediation="Pass an argument list with shell=False.",
        ),
    ]
    report = ScanReport(
        target="./sample_repo",
        files_scanned=5,
        files_skipped=1,
        findings=findings,
    )

    assert report.total_findings == 2
    assert report.severity_counts == {
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    dumped = report.model_dump()
    assert dumped["total_findings"] == 2
    assert dumped["severity_counts"]["critical"] == 1


def test_finding_rejects_oversized_snippet() -> None:
    with pytest.raises(ValidationError):
        Finding(
            rule_id="PY-SINK-001",
            title="Oversized snippet",
            severity=Severity.LOW,
            file_path="app.py",
            start_line=1,
            end_line=1,
            snippet="x" * (MAX_SNIPPET_LENGTH + 1),
            remediation="Truncate snippet.",
        )
