"""Tests for reporting formatters, SARIF 2.1.0, path normalization, and redaction."""

import json

import pytest

from sec_review import __version__
from sec_review.engine.config import ScanDiagnostic, ScanOutcome
from sec_review.reporting import (
    JSON_SCHEMA_VERSION,
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    build_sarif_dict,
    format_json,
    format_sarif,
    format_text,
    normalize_artifact_uri,
    validate_sarif_structure,
)
from sec_review.rules import REDACTION_MARKER
from sec_review.schemas import Confidence, Finding, ScanReport, Severity


def _sample_outcome(findings: list[Finding] | None = None) -> ScanOutcome:
    report = ScanReport(
        target="sample",
        files_scanned=2,
        files_skipped=0,
        findings=findings or [],
    )
    return ScanOutcome(
        report=report,
        diagnostics=(
            ScanDiagnostic(
                stage="parse",
                relative_path="broken.py",
                rule_id=None,
                message="SyntaxError: invalid syntax",
            ),
        ),
        truncated=False,
    )


def test_text_and_json_preserve_1_0_0_contract() -> None:
    finding = Finding(
        rule_id="PY-SINK-001",
        title="Dynamic code execution",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe_id="CWE-95",
        file_path="app/main.py",
        start_line=10,
        end_line=10,
        snippet="eval(x)",
        remediation="Avoid eval().",
    )
    outcome = _sample_outcome([finding])

    text_out = format_text(outcome, "my_app")
    assert "PY-SINK-001" in text_out
    assert "CWE-95" in text_out

    parsed = json.loads(format_json(outcome, "my_app"))
    assert parsed["schema_version"] == JSON_SCHEMA_VERSION == "1.0.0"
    assert parsed["tool_version"] == __version__
    assert parsed["report"]["target"] == "my_app"
    assert parsed["report"]["total_findings"] == 1
    assert parsed["diagnostics"][0]["stage"] == "parse"
    assert parsed["truncated"] is False


def test_sarif_structure_severity_cwe_and_notifications() -> None:
    findings = [
        Finding(
            rule_id="SEC-001",
            title="Hardcoded API key",
            severity=Severity.CRITICAL,
            cwe_id="CWE-798",
            file_path="cfg/settings.py",
            start_line=3,
            end_line=3,
            snippet="API_KEY = 'sk-1***REDACTED***'",
            remediation="Use env vars.",
        ),
        Finding(
            rule_id="PY-CRYPTO-001",
            title="Weak hash",
            severity=Severity.MEDIUM,
            cwe_id="CWE-327",
            file_path="utils/hash.py",
            start_line=8,
            end_line=8,
            snippet="hashlib.md5(b'x')",
            remediation="Use SHA-256.",
        ),
        Finding(
            rule_id="INFO-001",
            title="Informational note",
            severity=Severity.LOW,
            file_path="notes.txt",
            start_line=1,
            end_line=1,
            snippet="",
            remediation="Review.",
        ),
    ]
    sarif_str = format_sarif(_sample_outcome(findings), "repo")
    doc = json.loads(sarif_str)
    validate_sarif_structure(doc)

    assert doc["$schema"] == SARIF_SCHEMA_URI
    assert doc["version"] == SARIF_VERSION == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Sentinel AI"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "INFO-001",
        "PY-CRYPTO-001",
        "SEC-001",
    ]
    assert [r["level"] for r in run["results"]] == ["error", "warning", "note"]
    assert run["results"][0]["properties"]["cwe_id"] == "CWE-798"

    inv = run["invocations"][0]
    assert inv["executionSuccessful"] is True
    assert len(inv["toolExecutionNotifications"]) == 1
    assert "locations" not in inv["toolExecutionNotifications"][0]


def test_independent_redaction_across_all_formats_without_mutating() -> None:
    leaked_secret = "sk-" + "live-9876543210abcdef9876543210"
    leaked_win_path = r"C:\Users\alice\secret_project\app.py"
    leaked_posix_path = "/home/alice/secret_project/app.py"

    finding = Finding(
        rule_id="CUSTOM-1",
        title=f"Secret in {leaked_win_path}",
        severity=Severity.HIGH,
        file_path="app.py",
        start_line=1,
        end_line=1,
        snippet=f'KEY = "{leaked_secret}" # {leaked_posix_path}',
        remediation=f"Remove from {leaked_win_path}",
    )
    outcome = ScanOutcome(
        report=ScanReport(
            target=leaked_win_path,
            files_scanned=1,
            files_skipped=0,
            findings=[finding],
        ),
        diagnostics=(
            ScanDiagnostic(
                stage="rule",
                relative_path="app.py",
                rule_id="CUSTOM-1",
                message=f"Failed at {leaked_posix_path} with {leaked_secret}",
            ),
        ),
    )

    for rendered in (
        format_text(outcome, leaked_win_path),
        format_json(outcome, leaked_win_path),
        format_sarif(outcome, leaked_win_path),
    ):
        assert leaked_secret not in rendered
        assert leaked_win_path not in rendered
        assert leaked_posix_path not in rendered
        assert REDACTION_MARKER in rendered

    # Original finding object remains unmutated
    assert leaked_secret in finding.snippet


def test_path_normalization_portability_and_fail_closed_rejection() -> None:
    assert normalize_artifact_uri("src\\app\\main.py") == "src/app/main.py"
    assert normalize_artifact_uri("My Project/café #1?.py") == "My%20Project/caf%C3%A9%20%231%3F.py"

    for bad_path in (
        "",
        "   ",
        "a\x00b.py",
        "../escape.py",
        "sub/../escape.py",
        "./rel.py",
        "/etc/passwd",
        r"C:\Users\alice\app.py",
        "D:app.py",
        r"\\server\share\file.py",
        "//server/share/file.py",
    ):
        with pytest.raises(ValueError):
            normalize_artifact_uri(bad_path)


def test_fingerprint_determinism_and_sensitivity_to_location_changes() -> None:
    f1 = Finding(
        rule_id="PY-SINK-001",
        title="Use of eval()",
        severity=Severity.HIGH,
        file_path="app.py",
        start_line=5,
        end_line=5,
        snippet="eval(x)",
        remediation="Avoid eval().",
    )
    f2_moved = f1.model_copy(update={"start_line": 6, "end_line": 6})
    f3_other_file = f1.model_copy(update={"file_path": "other.py"})

    d1 = build_sarif_dict(_sample_outcome([f1]))
    d1_repeat = build_sarif_dict(_sample_outcome([f1]))
    d2 = build_sarif_dict(_sample_outcome([f2_moved]))
    d3 = build_sarif_dict(_sample_outcome([f3_other_file]))

    fp1 = d1["runs"][0]["results"][0]["fingerprints"]["sentinelAi/v1"]
    assert fp1 == d1_repeat["runs"][0]["results"][0]["fingerprints"]["sentinelAi/v1"]
    assert fp1 != d2["runs"][0]["results"][0]["fingerprints"]["sentinelAi/v1"]
    assert fp1 != d3["runs"][0]["results"][0]["fingerprints"]["sentinelAi/v1"]


def test_validate_sarif_structure_rejects_malformed_documents() -> None:
    valid = build_sarif_dict(_sample_outcome())
    validate_sarif_structure(valid)

    bad_version = json.loads(json.dumps(valid))
    bad_version["version"] = "2.0.0"
    with pytest.raises(ValueError, match="2.1.0"):
        validate_sarif_structure(bad_version)

    bad_runs = json.loads(json.dumps(valid))
    bad_runs["runs"] = []
    with pytest.raises(ValueError, match="runs"):
        validate_sarif_structure(bad_runs)

    bad_rule_ref = json.loads(json.dumps(valid))
    bad_rule_ref["runs"][0]["results"].append(
        {
            "ruleId": "UNKNOWN-999",
            "level": "error",
            "message": {"text": "x"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}],
        }
    )
    with pytest.raises(ValueError, match="unknown ruleId"):
        validate_sarif_structure(bad_rule_ref)

    bad_uri_base = json.loads(json.dumps(valid))
    bad_uri_base["runs"][0]["results"].append(
        {
            "ruleId": "SEC-001",
            "level": "error",
            "message": {"text": "x"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "a.py", "uriBaseId": "%UNDECLARED%"}
                    }
                }
            ],
        }
    )
    bad_uri_base["runs"][0]["tool"]["driver"]["rules"].append({"id": "SEC-001"})
    with pytest.raises(ValueError, match="uriBaseId"):
        validate_sarif_structure(bad_uri_base)

    not_json = json.loads(json.dumps(valid))
    not_json["runs"][0]["extra"] = object()
    with pytest.raises(ValueError, match="JSON-serializable"):
        validate_sarif_structure(not_json)


def test_p8_001_rejects_encoded_and_double_encoded_traversal() -> None:
    assert normalize_artifact_uri("100%_real.py") == "100%25_real.py"

    for bad_encoded in (
        "%2e%2e/secret.py",
        "%2e%2e%5csecret.py",
        "%252e%252e/secret.py",
        "%2E%2E/secret.py",
        "sub/%2e%2e/secret.py",
        "%2fetc%2fpasswd",
        "%25252e%25252e/secret.py",
    ):
        with pytest.raises(ValueError):
            normalize_artifact_uri(bad_encoded)


def test_p8_002_sanitizes_forward_slash_drive_paths_in_text_and_json() -> None:
    win_fwd = "C:/Users/alice/private/project/app.py"
    finding = Finding(
        rule_id="PY-SINK-001",
        title="Eval usage",
        severity=Severity.HIGH,
        file_path=win_fwd,
        start_line=4,
        end_line=4,
        snippet="eval(x)",
        remediation="Avoid eval.",
    )
    outcome = ScanOutcome(
        report=ScanReport(target=win_fwd, files_scanned=1, files_skipped=0, findings=[finding]),
        diagnostics=(
            ScanDiagnostic(
                stage="parse",
                relative_path=win_fwd,
                rule_id=None,
                message=f"SyntaxError in {win_fwd}",
            ),
        ),
    )

    text_out = format_text(outcome, win_fwd)
    json_out = format_json(outcome, win_fwd)
    assert win_fwd not in text_out
    assert win_fwd not in json_out
    assert "<HOST_PATH>" in text_out
    assert "<HOST_PATH>" in json_out
    assert finding.file_path == win_fwd


def test_p8_003_and_p8_004_execution_status_and_uri_base() -> None:
    finding = Finding(
        rule_id="SEC-001",
        title="Key",
        severity=Severity.CRITICAL,
        file_path="sub/cfg.py",
        start_line=1,
        end_line=1,
        snippet="KEY='sk-1***REDACTED***'",
        remediation="Use env.",
    )
    ok_doc = build_sarif_dict(_sample_outcome([finding]), execution_successful=True)
    assert ok_doc["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert ok_doc["runs"][0]["originalUriBaseIds"] == {"%SRCROOT%": {"uri": "./"}}
    art_loc = ok_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]
    assert art_loc["uriBaseId"] == "%SRCROOT%"
    assert art_loc["uri"] == "sub/cfg.py"

    failed_doc = build_sarif_dict(_sample_outcome([]), execution_successful=False)
    assert failed_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
