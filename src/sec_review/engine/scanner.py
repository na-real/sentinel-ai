"""Core scanning orchestration pipeline: ingest -> parse -> rules -> report.

Timeout model:
    This module uses *cooperative* monotonic deadline checks between file and
    rule boundaries (``per_file_timeout_seconds`` and ``total_scan_timeout_seconds``).
    It does not preemptively kill an already-running in-process rule call; hard
    process-level preemption is reserved for a future isolated-worker capability.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from sec_review.engine.config import ScanConfig, ScanDiagnostic, ScanOutcome
from sec_review.ingestion.collector import collect_files
from sec_review.parsing.parser import parse_files
from sec_review.rules.registry import RuleRegistry, discover_builtin_rules
from sec_review.schemas.findings import Finding, ScanReport, Severity

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _append_diagnostic(
    diagnostics: list[ScanDiagnostic],
    limit: int,
    diag: ScanDiagnostic,
) -> None:
    if len(diagnostics) < limit:
        diagnostics.append(diag)


def _deduplicate_and_sort(findings: list[Finding], max_findings: int) -> tuple[list[Finding], bool]:
    seen: set[tuple[str, str, int, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (
            finding.rule_id,
            finding.file_path,
            finding.start_line,
            finding.end_line,
            finding.snippet,
        )
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    unique.sort(
        key=lambda f: (
            _SEVERITY_ORDER[f.severity],
            f.file_path,
            f.start_line,
            f.end_line,
            f.rule_id,
        )
    )
    truncated = len(unique) > max_findings
    return unique[:max_findings], truncated


def scan(
    config: ScanConfig,
    *,
    registry: RuleRegistry | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> ScanOutcome:
    """Execute a full deterministic static-analysis scan on ``config.target``."""
    scan_start = clock()
    total_deadline = scan_start + config.total_scan_timeout_seconds

    collection = collect_files(config.target, config.collection)
    parsed = parse_files(collection.files, config.parse)

    diagnostics: list[ScanDiagnostic] = []
    for p_diag in parsed.diagnostics:
        _append_diagnostic(
            diagnostics,
            config.max_diagnostics,
            ScanDiagnostic(
                stage="parse",
                relative_path=p_diag.relative_path,
                rule_id=None,
                message=p_diag.message,
            ),
        )

    active_registry = registry if registry is not None else discover_builtin_rules()
    rules = active_registry.list_rules(
        enabled_rules=config.enabled_rules,
        disabled_rules=config.disabled_rules,
        min_severity=config.min_severity,
    )

    if config.enable_plugins:
        _append_diagnostic(
            diagnostics,
            config.max_diagnostics,
            ScanDiagnostic(
                stage="engine",
                relative_path=".",
                rule_id=None,
                message="Third-party plugin execution is not enabled in this build.",
            ),
        )

    if config.enable_ai_review:
        _append_diagnostic(
            diagnostics,
            config.max_diagnostics,
            ScanDiagnostic(
                stage="engine",
                relative_path=".",
                rule_id=None,
                message="Optional AI review is separated and not enabled in core scan.",
            ),
        )

    collected_findings: list[Finding] = []
    truncated = False

    for parsed_file in parsed.files:
        if clock() >= total_deadline:
            truncated = True
            _append_diagnostic(
                diagnostics,
                config.max_diagnostics,
                ScanDiagnostic(
                    stage="engine",
                    relative_path=parsed_file.relative_path,
                    rule_id=None,
                    message="Total scan timeout budget exceeded; remaining files cancelled.",
                ),
            )
            break

        file_deadline = min(clock() + config.per_file_timeout_seconds, total_deadline)

        for rule in rules:
            if clock() >= total_deadline:
                truncated = True
                _append_diagnostic(
                    diagnostics,
                    config.max_diagnostics,
                    ScanDiagnostic(
                        stage="engine",
                        relative_path=parsed_file.relative_path,
                        rule_id=rule.metadata.rule_id,
                        message="Total scan timeout budget exceeded; remaining rules cancelled.",
                    ),
                )
                break

            if clock() >= file_deadline:
                truncated = True
                _append_diagnostic(
                    diagnostics,
                    config.max_diagnostics,
                    ScanDiagnostic(
                        stage="engine",
                        relative_path=parsed_file.relative_path,
                        rule_id=rule.metadata.rule_id,
                        message="Per-file timeout budget exceeded; skipping remaining rules.",
                    ),
                )
                break

            langs = rule.metadata.supported_languages
            if "*" not in langs and parsed_file.language not in langs:
                continue

            try:
                rule_findings = rule.evaluate(parsed_file)
            except MemoryError:
                raise
            except Exception as exc:
                _append_diagnostic(
                    diagnostics,
                    config.max_diagnostics,
                    ScanDiagnostic(
                        stage="rule",
                        relative_path=parsed_file.relative_path,
                        rule_id=rule.metadata.rule_id,
                        message=f"Rule failed: {type(exc).__name__}",
                    ),
                )
                continue

            for finding in rule_findings:
                collected_findings.append(finding)
                if len(collected_findings) >= config.max_findings:
                    truncated = True
                    _append_diagnostic(
                        diagnostics,
                        config.max_diagnostics,
                        ScanDiagnostic(
                            stage="engine",
                            relative_path=parsed_file.relative_path,
                            rule_id=rule.metadata.rule_id,
                            message=f"max_findings ({config.max_findings}) reached.",
                        ),
                    )
                    break

            if len(collected_findings) >= config.max_findings:
                break

        if truncated and (
            clock() >= total_deadline or len(collected_findings) >= config.max_findings
        ):
            break

    final_findings, dedup_truncated = _deduplicate_and_sort(
        collected_findings,
        config.max_findings,
    )
    report = ScanReport(
        target=str(config.target),
        files_scanned=len(parsed.files),
        files_skipped=len(collection.skipped),
        findings=final_findings,
    )
    return ScanOutcome(
        report=report,
        diagnostics=tuple(diagnostics),
        truncated=truncated or dedup_truncated,
    )


def scan_target(
    target: str | Path,
    *,
    registry: RuleRegistry | None = None,
) -> ScanOutcome:
    """Convenience wrapper to scan ``target`` using default ``ScanConfig``."""
    return scan(ScanConfig(target=target), registry=registry)
