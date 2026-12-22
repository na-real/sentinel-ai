"""SARIF 2.1.0 serializer, fail-closed URI normalizer, and structural validator.

Note on validation scope:
    ``validate_sarif_structure()`` performs lightweight structural validation
    using only the Python standard library. It does not claim complete OASIS
    SARIF 2.1.0 JSON Schema validation.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, unquote

from sec_review import __version__
from sec_review.engine.config import ScanDiagnostic, ScanOutcome
from sec_review.reporting.sanitize import sanitize_text
from sec_review.rules.base import RuleMetadata
from sec_review.schemas.findings import Finding, Severity

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
_VALID_SARIF_LEVELS = frozenset({"error", "warning", "note", "none"})

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_SORT_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _validate_relative_path_candidate(candidate: str) -> list[str]:
    if not candidate or not candidate.strip():
        raise ValueError("Artifact path must be non-empty.")
    if "\x00" in candidate:
        raise ValueError("Artifact path must not contain null bytes.")
    if candidate.startswith(("\\\\", "//", "/")):
        raise ValueError("Artifact path must be relative to scan root.")
    if len(candidate) >= 2 and candidate[1] == ":" and candidate[0].isalpha():
        raise ValueError("Artifact path must not contain a Windows drive prefix.")

    parts = candidate.replace("\\", "/").split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("Artifact path contains empty or traversal segments.")
    if ":" in parts[0]:
        raise ValueError("Artifact path must not contain drive or scheme prefixes.")
    return parts


def normalize_artifact_uri(file_path: str) -> str:
    """Strictly validate and normalize a relative path into a portable SARIF URI.

    Fail-closed: rejects empty paths, null bytes, UNC paths, Windows drive-qualified
    paths, absolute POSIX paths, ``.`` / ``..`` traversal segments, and percent-encoded
    or double-encoded traversal/ambiguous inputs.
    """
    parts = _validate_relative_path_candidate(file_path)

    decoded = file_path
    for _ in range(2):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        _validate_relative_path_candidate(next_decoded)
        decoded = next_decoded

    if unquote(decoded) != decoded:
        raise ValueError("Artifact path contains ambiguous multi-encoded sequences.")

    posix_path = "/".join(parts)
    return quote(posix_path, safe="/-_.~")


def compute_finding_fingerprint(
    finding: Finding,
    normalized_uri: str,
    sanitized_snippet: str,
    sanitized_title: str,
) -> str:
    """Compute a deterministic SHA-256 identity for a finding (no timestamps/secrets)."""
    content_basis = sanitized_snippet or sanitized_title
    raw = "\0".join(
        (
            finding.rule_id,
            normalized_uri,
            str(finding.start_line),
            str(finding.end_line),
            content_basis,
        )
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _compute_line_hash(normalized_uri: str, start_line: int, sanitized_snippet: str) -> str:
    raw = f"{normalized_uri}\0{start_line}\0{sanitized_snippet}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _build_rule_entry(
    rule_id: str,
    *,
    name: str,
    short_desc: str,
    remediation: str,
    severity: Severity,
    cwe_id: str | None,
    tags: Sequence[str] = (),
) -> dict[str, Any]:
    props: dict[str, Any] = {}
    if cwe_id:
        props["cwe_id"] = cwe_id
    if tags:
        props["tags"] = sorted(tags)

    entry: dict[str, Any] = {
        "id": rule_id,
        "name": sanitize_text(name),
        "shortDescription": {"text": sanitize_text(short_desc)},
        "help": {"text": sanitize_text(remediation)},
        "defaultConfiguration": {"level": _SEVERITY_TO_SARIF_LEVEL[severity]},
    }
    if props:
        entry["properties"] = props
    return entry


def _notification_level(diag: ScanDiagnostic) -> str:
    if diag.stage in {"parse", "rule"}:
        return "warning"
    if "timeout" in diag.message.lower() or "error" in diag.message.lower():
        return "error"
    return "note"


def build_sarif_dict(
    outcome: ScanOutcome,
    target_label: str = "target",
    *,
    rules: Sequence[RuleMetadata] | None = None,
    execution_successful: bool = True,
) -> dict[str, Any]:
    """Build a deterministic SARIF 2.1.0 dictionary from ``ScanOutcome``."""
    _ = sanitize_text(target_label)  # Reserved for sanitized metadata only

    rule_map: dict[str, dict[str, Any]] = {}
    if rules is not None:
        for meta in rules:
            rule_map[meta.rule_id] = _build_rule_entry(
                meta.rule_id,
                name=meta.title,
                short_desc=meta.description,
                remediation=meta.remediation,
                severity=meta.severity,
                cwe_id=meta.cwe_id,
                tags=tuple(meta.tags),
            )

    sorted_findings = sorted(
        outcome.report.findings,
        key=lambda f: (
            _SEVERITY_SORT_RANK[f.severity],
            f.file_path,
            f.start_line,
            f.end_line,
            f.rule_id,
        ),
    )

    results: list[dict[str, Any]] = []
    for finding in sorted_findings:
        normalized_uri = normalize_artifact_uri(finding.file_path)
        safe_title = sanitize_text(finding.title)
        safe_snippet = sanitize_text(finding.snippet)
        safe_remediation = sanitize_text(finding.remediation)

        if finding.rule_id not in rule_map:
            rule_map[finding.rule_id] = _build_rule_entry(
                finding.rule_id,
                name=safe_title,
                short_desc=safe_title,
                remediation=safe_remediation,
                severity=finding.severity,
                cwe_id=finding.cwe_id,
            )

        physical_location: dict[str, Any] = {
            "artifactLocation": {
                "uri": normalized_uri,
                "uriBaseId": "%SRCROOT%",
            }
        }
        if finding.start_line >= 1:
            end_line = max(finding.start_line, finding.end_line)
            region: dict[str, Any] = {
                "startLine": finding.start_line,
                "endLine": end_line,
            }
            if safe_snippet:
                region["snippet"] = {"text": safe_snippet}
            physical_location["region"] = region

        fp = compute_finding_fingerprint(finding, normalized_uri, safe_snippet, safe_title)
        result_entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _SEVERITY_TO_SARIF_LEVEL[finding.severity],
            "message": {"text": safe_title},
            "locations": [{"physicalLocation": physical_location}],
            "fingerprints": {"sentinelAi/v1": fp},
            "properties": {
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "remediation": safe_remediation,
            },
        }
        if finding.cwe_id:
            result_entry["properties"]["cwe_id"] = finding.cwe_id
        if finding.start_line >= 1 and safe_snippet:
            result_entry["partialFingerprints"] = {
                "primaryLocationLineHash": _compute_line_hash(
                    normalized_uri,
                    finding.start_line,
                    safe_snippet,
                )
            }
        results.append(result_entry)

    notifications = [
        {
            "level": _notification_level(diag),
            "message": {"text": f"[{diag.stage}] {sanitize_text(diag.message)}"},
            **(
                {"associatedRule": {"id": diag.rule_id}}
                if diag.rule_id and diag.rule_id in rule_map
                else {}
            ),
        }
        for diag in outcome.diagnostics
    ]

    ordered_rules = [rule_map[rid] for rid in sorted(rule_map)]
    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sentinel AI",
                        "semanticVersion": __version__,
                        "rules": ordered_rules,
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": "./"},
                },
                "invocations": [
                    {
                        "executionSuccessful": execution_successful,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": results,
            }
        ],
    }
    validate_sarif_structure(sarif_doc)
    return sarif_doc


def format_sarif(
    outcome: ScanOutcome,
    target_label: str = "target",
    *,
    rules: Sequence[RuleMetadata] | None = None,
    execution_successful: bool = True,
) -> str:
    """Serialize ``ScanOutcome`` to a deterministic SARIF 2.1.0 JSON string."""
    doc = build_sarif_dict(
        outcome,
        target_label,
        rules=rules,
        execution_successful=execution_successful,
    )
    return json.dumps(doc, indent=2)


def _validate_fingerprint_map(mapping: object, field_name: str) -> None:
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError(f"SARIF {field_name} must be a non-empty object.")
    for key, val in mapping.items():
        if not isinstance(key, str) or not key or not isinstance(val, str) or not val:
            raise ValueError(f"SARIF {field_name} entries must map non-empty strings.")


def validate_sarif_structure(sarif_doc: dict[str, Any]) -> None:
    """Perform lightweight stdlib structural validation on a SARIF 2.1.0 document."""
    try:
        json.dumps(sarif_doc)
    except (TypeError, ValueError) as exc:
        raise ValueError("SARIF document is not JSON-serializable.") from exc

    if sarif_doc.get("$schema") != SARIF_SCHEMA_URI:
        raise ValueError("Missing or invalid SARIF $schema URI.")
    if sarif_doc.get("version") != SARIF_VERSION:
        raise ValueError("SARIF version must be '2.1.0'.")

    runs = sarif_doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF 'runs' must be a non-empty list.")

    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("Each SARIF run must be an object.")
        driver = run.get("tool", {}).get("driver")
        if not isinstance(driver, dict) or not driver.get("name"):
            raise ValueError("SARIF run must define tool.driver.name.")
        rules = driver.get("rules")
        if not isinstance(rules, list):
            raise ValueError("SARIF tool.driver.rules must be a list.")

        rule_ids: set[str] = set()
        for rule in rules:
            if not isinstance(rule, dict) or not rule.get("id"):
                raise ValueError("Each SARIF rule must define an 'id'.")
            rule_ids.add(rule["id"])

        uri_bases = run.get("originalUriBaseIds", {})
        if not isinstance(uri_bases, dict):
            raise ValueError("SARIF originalUriBaseIds must be an object.")

        invocations = run.get("invocations")
        if not isinstance(invocations, list) or not invocations:
            raise ValueError("SARIF run must include at least one invocation.")
        for inv in invocations:
            if not isinstance(inv, dict) or not isinstance(inv.get("executionSuccessful"), bool):
                raise ValueError("SARIF invocation must include boolean executionSuccessful.")

        results = run.get("results")
        if not isinstance(results, list):
            raise ValueError("SARIF results must be a list.")
        for res in results:
            if not isinstance(res, dict):
                raise ValueError("Each SARIF result must be an object.")
            if res.get("ruleId") not in rule_ids:
                raise ValueError(f"SARIF result references unknown ruleId: {res.get('ruleId')}")
            if res.get("level") not in _VALID_SARIF_LEVELS:
                raise ValueError(f"Invalid SARIF result level: {res.get('level')}")
            msg = res.get("message")
            if not isinstance(msg, dict) or not isinstance(msg.get("text"), str):
                raise ValueError("SARIF result must include message.text.")
            if "fingerprints" in res:
                _validate_fingerprint_map(res["fingerprints"], "fingerprints")
            if "partialFingerprints" in res:
                _validate_fingerprint_map(res["partialFingerprints"], "partialFingerprints")

            locs = res.get("locations")
            if not isinstance(locs, list) or not locs:
                raise ValueError("SARIF result must include at least one location.")
            for loc in locs:
                phys = loc.get("physicalLocation", {})
                art_loc = phys.get("artifactLocation", {})
                uri = art_loc.get("uri")
                if not isinstance(uri, str) or not uri:
                    raise ValueError("SARIF location must include artifactLocation.uri.")
                uri_base_id = art_loc.get("uriBaseId")
                if uri_base_id is not None and uri_base_id not in uri_bases:
                    raise ValueError(f"Undeclared SARIF uriBaseId: {uri_base_id}")
                if "region" in phys:
                    reg = phys["region"]
                    start = reg.get("startLine")
                    end = reg.get("endLine", start)
                    if not isinstance(start, int) or start < 1:
                        raise ValueError("SARIF region.startLine must be >= 1.")
                    if not isinstance(end, int) or end < start:
                        raise ValueError("SARIF region.endLine must be >= startLine.")
