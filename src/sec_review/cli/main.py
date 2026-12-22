"""Thin, hardened CLI adapter over the Sentinel AI core scanning engine."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from sec_review import __version__
from sec_review.engine import ScanConfig, ScanOutcome, scan
from sec_review.ingestion import CollectionConfig
from sec_review.schemas.findings import Severity

JSON_SCHEMA_VERSION = "1.0.0"

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INVALID_INPUT = 2
EXIT_EXECUTION_ERROR = 3

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class _CliInputError(ValueError):
    """Raised when CLI arguments, target paths, or output paths are invalid."""


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    try:
        lstat_res = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(lstat_res, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (attrs & reparse_flag))


def _validate_output_path(raw_output: str, *, force: bool) -> Path:
    output_path = Path(raw_output)
    if _is_reparse_or_symlink(output_path):
        raise _CliInputError("Output path cannot be a symlink, junction, or reparse point.")

    for parent in output_path.parents:
        if parent.exists() and _is_reparse_or_symlink(parent):
            raise _CliInputError("Output parent directory cannot be a symlink or junction.")

    if output_path.exists():
        if output_path.is_dir():
            raise _CliInputError("Output path cannot be a directory.")
        if not output_path.is_file():
            raise _CliInputError("Output path must be a regular file.")
        if not force:
            raise _CliInputError("Output file already exists; pass --force to overwrite.")

    return output_path


def _write_output_file(output_path: Path, content: str, *, force: bool) -> None:
    """Safely write UTF-8 output using O_EXCL (new) or atomic temp+os.replace (--force).

    Limitation:
        Eliminates destination-symlink following and partial-write truncation,
        but cannot prevent all races if an attacker can modify the parent directory.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(output_path.parent) or _is_reparse_or_symlink(output_path):
        raise _CliInputError("Output path cannot be a symlink, junction, or reparse point.")

    encoded = content.encode("utf-8")

    if not force:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(output_path, flags, 0o600)
        except FileExistsError as exc:
            raise _CliInputError(
                "Output file already exists; pass --force to overwrite."
            ) from exc
        except OSError as exc:
            raise _CliInputError(f"Cannot create output file safely: {type(exc).__name__}") from exc

        try:
            handle = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(encoded)
            handle.flush()
        return

    if output_path.exists():
        if output_path.is_dir():
            raise _CliInputError("Output path cannot be a directory.")
        if not output_path.is_file():
            raise _CliInputError("Output path must be a regular file.")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=output_path.parent,
            prefix=".sec-review-",
            suffix=".tmp",
            mode="wb",
            delete=False,
        ) as tmp_handle:
            tmp_path = Path(tmp_handle.name)
            tmp_handle.write(encoded)
            tmp_handle.flush()
        # File handle is closed before os.replace() (required on Windows).
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def _format_json(outcome: ScanOutcome, sanitized_target: str) -> str:
    sanitized_report = outcome.report.model_copy(update={"target": sanitized_target})
    payload = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool_version": __version__,
        "report": sanitized_report.model_dump(mode="json"),
        "diagnostics": [
            {
                "stage": d.stage,
                "relative_path": d.relative_path,
                "rule_id": d.rule_id,
                "message": d.message,
            }
            for d in outcome.diagnostics
        ],
        "truncated": outcome.truncated,
    }
    return json.dumps(payload, indent=2)


def _format_text(outcome: ScanOutcome, sanitized_target: str) -> str:
    report = outcome.report
    lines = [
        f"Sentinel AI ({__version__}) — Scan Report",
        f"Target: {sanitized_target}",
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
            lines.append(
                f"[{finding.severity.value.upper()}] {finding.rule_id}{cwe}: "
                f"{finding.title} ({finding.file_path}:{finding.start_line})"
            )
            if finding.snippet:
                lines.append(f"  Snippet: {finding.snippet}")
            lines.append(f"  Remediation: {finding.remediation}")
    else:
        lines.append("No findings detected.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Build the ``sec-review`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="sec-review",
        description="Sentinel AI static security code-review CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"sec-review {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser(
        "scan",
        help="Run a static security scan on a file or directory.",
    )
    scan_parser.add_argument("target", help="Directory or file path to scan.")
    scan_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format (default: text).",
    )
    scan_parser.add_argument(
        "--output",
        default=None,
        help="Write scan output to a file instead of stdout.",
    )
    scan_parser.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing --output file.",
    )
    scan_parser.add_argument(
        "--min-severity",
        choices=("critical", "high", "medium", "low", "info"),
        default="info",
        help="Minimum severity included in reported findings (default: info).",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default="info",
        help="Minimum severity that triggers exit code 1 (default: info).",
    )
    scan_parser.add_argument(
        "--enable-rule",
        action="append",
        default=None,
        dest="enabled_rules",
        help="Enable only specified rule IDs (repeatable).",
    )
    scan_parser.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        dest="disabled_rules",
        help="Disable specified rule IDs (repeatable).",
    )
    scan_parser.add_argument(
        "--max-files",
        type=int,
        default=2_000,
        help="Maximum number of files to scan (default: 2000).",
    )
    scan_parser.add_argument(
        "--max-findings",
        type=int,
        default=5_000,
        help="Maximum number of findings to report (default: 5000).",
    )
    scan_parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Total scan cooperative timeout budget in seconds (default: 60.0).",
    )
    return parser


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Execute the CLI and return a deterministic exit code (0, 1, 2, or 3)."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = build_parser()

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_INVALID_INPUT

    if args.command != "scan":
        print("Error: Unsupported command.", file=err)
        return EXIT_INVALID_INPUT

    try:
        output_path = (
            _validate_output_path(args.output, force=args.force)
            if args.output is not None
            else None
        )
        collection_cfg = CollectionConfig(max_files=args.max_files)
        scan_cfg = ScanConfig(
            target=args.target,
            collection=collection_cfg,
            enabled_rules=(
                frozenset(args.enabled_rules) if args.enabled_rules is not None else None
            ),
            disabled_rules=frozenset(args.disabled_rules),
            min_severity=Severity(args.min_severity),
            total_scan_timeout_seconds=args.timeout,
            max_findings=args.max_findings,
        )
        target_path = Path(args.target)
        if not target_path.exists():
            raise FileNotFoundError("Scan target does not exist.")
    except (ValueError, FileNotFoundError, PermissionError, OSError) as exc:
        print(f"Error: {exc}", file=err)
        return EXIT_INVALID_INPUT

    try:
        outcome = scan(scan_cfg)
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"Error: {exc}", file=err)
        return EXIT_INVALID_INPUT
    except Exception as exc:
        print(f"Scan failed: {type(exc).__name__}", file=err)
        return EXIT_EXECUTION_ERROR

    sanitized_target = target_path.name or "target"
    rendered = (
        _format_json(outcome, sanitized_target)
        if args.output_format == "json"
        else _format_text(outcome, sanitized_target)
    )

    if output_path is not None:
        try:
            _write_output_file(output_path, rendered + "\n", force=args.force)
        except _CliInputError as exc:
            print(f"Error: {exc}", file=err)
            return EXIT_INVALID_INPUT
        except OSError as exc:
            print(f"Error: Failed to write output file ({type(exc).__name__}).", file=err)
            return EXIT_INVALID_INPUT
    else:
        print(rendered, file=out)

    if outcome.diagnostics and args.output_format == "text":
        for diag in outcome.diagnostics:
            print(
                f"[diagnostic:{diag.stage}] {diag.relative_path}: {diag.message}",
                file=err,
            )

    fail_rank = _SEVERITY_RANK[Severity(args.fail_on)]
    has_blocking = any(
        _SEVERITY_RANK[finding.severity] >= fail_rank
        for finding in outcome.report.findings
    )
    return EXIT_FINDINGS if has_blocking else EXIT_OK


def main() -> None:
    """Console script entrypoint for ``sec-review``."""
    sys.exit(run_cli())
