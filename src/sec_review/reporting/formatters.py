"""Text and versioned JSON report formatters."""

from __future__ import annotations

import json

from sec_review import __version__
from sec_review.engine.config import ScanOutcome
from sec_review.reporting.sanitize import sanitize_text

JSON_SCHEMA_VERSION = "1.0.0"


def format_json(outcome: ScanOutcome, target_label: str) -> str:
    """Serialize ``ScanOutcome`` to the stable CLI JSON ``1.0.0`` contract."""
    sanitized_target = sanitize_text(target_label) or "target"
    sanitized_findings = [
        finding.model_copy(
            update={
                "title": sanitize_text(finding.title),
                "file_path": sanitize_text(finding.file_path),
                "snippet": sanitize_text(finding.snippet),
                "remediation": sanitize_text(finding.remediation),
            }
        )
        for finding in outcome.report.findings
    ]
    sanitized_report = outcome.report.model_copy(
        update={
            "target": sanitized_target,
            "findings": sanitized_findings,
        }
    )
    payload = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool_version": __version__,
        "report": sanitized_report.model_dump(mode="json"),
        "diagnostics": [
            {
                "stage": d.stage,
                "relative_path": sanitize_text(d.relative_path),
                "rule_id": d.rule_id,
                "message": sanitize_text(d.message),
            }
            for d in outcome.diagnostics
        ],
        "truncated": outcome.truncated,
    }
    return json.dumps(payload, indent=2)


def format_text(outcome: ScanOutcome, target_label: str) -> str:
    """Format ``ScanOutcome`` as human-readable terminal text with redaction."""
    report = outcome.report
    safe_target = sanitize_text(target_label) or "target"
    lines = [
        f"Sentinel AI ({__version__}) — Scan Report",
        f"Target: {safe_target}",
        (
            f"Files scanned: {report.files_scanned} | "
            f"Files skipped: {report.files_skipped} | "
            f"Total findings: {report.total_findings}"
        ),
    ]
    if report.findings:
        lines.append("")
        for finding in report.findings:
            cwe = f" [{finding.cwe_id}]" if finding.cwe_id else ""
            safe_path = sanitize_text(finding.file_path)
            lines.append(
                f"[{finding.severity.value.upper()}] {finding.rule_id}{cwe}: "
                f"{sanitize_text(finding.title)} ({safe_path}:{finding.start_line})"
            )
            safe_snippet = sanitize_text(finding.snippet)
            if safe_snippet:
                lines.append(f"  Snippet: {safe_snippet}")
            lines.append(f"  Remediation: {sanitize_text(finding.remediation)}")
    else:
        lines.append("No findings detected.")
    return "\n".join(lines)
