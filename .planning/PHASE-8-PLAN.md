# Phase 8: Reporting & SARIF — Implementation Plan (Amended)

- **Status:** Planning amended with mandatory architecture decisions — **awaiting explicit approval before implementation**.
- **Dependencies:** Phase 5 (`engine/`), Phase 7 (`cli/`).
- **Requirements Covered:** `REQ-SEC-03`, `REQ-REP-01`, `REQ-CLI-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Current Capabilities & Gaps (Inspected)
- **Implemented:** `ScanReport` & `Finding` (`src/sec_review/schemas/findings.py`), `ScanOutcome` & `ScanDiagnostic` (`src/sec_review/engine/config.py`), and inline `_format_text()` / `_format_json()` (`schema_version: "1.0.0"`) inside `src/sec_review/cli/main.py`.
- **Gaps:**
  1. Formatting logic is coupled to `cli/main.py` instead of a shared `src/sec_review/reporting/` package.
  2. No SARIF 2.1.0 serializer or CLI `--format sarif` support.
  3. No independent reporting-layer redaction/sanitization boundary.
  4. No strict URI normalization, stable finding fingerprints, invocation notifications, or SARIF structural validation.

---

## 2. Resolved Architecture Decisions

### Decision 1: SARIF Diagnostics Mapping (`runs[0].invocations[0].toolExecutionNotifications`)
- Sanitized `ScanOutcome.diagnostics` are mapped into `runs[0].invocations[0].toolExecutionNotifications`, **never** into `results` (execution diagnostics are not security findings).
- `executionSuccessful`: `True` when scan completed without fatal execution failure; `False` if scan was aborted/failed.
- Preserve sanitized diagnostic messages without exposing secrets or host filesystem paths.
- Map notification levels (`"warning"` / `"error"` / `"note"`) only when the diagnostic source provides sufficient information; default safely without fabricating source `locations`.

### Decision 2: FastAPI Scope
- FastAPI remains **JSON-only** in Phase 8 (`?format=sarif` is **not** added, and existing API endpoints/schemas are untouched).
- SARIF 2.1.0 output is exposed strictly through `src/sec_review/reporting/` and CLI `--format sarif`.

### Decision 3: Strong Path Normalization & Artifact URIs
- `normalize_artifact_uri(file_path: str) -> str` enforces fail-closed path validation **before** normalization (never silently converting an unsafe path into a seemingly valid relative path):
  1. Reject empty/whitespace-only or null-byte (`\x00`) paths.
  2. Reject UNC paths (`\\server\share`, `//server/share`), Windows drive-qualified paths (`C:\...`, `C:foo`), and absolute POSIX paths (`/etc/passwd`) when they cannot be safely represented relative to the scan root.
  3. Reject any `..` or `.` traversal components **before** normalization.
  4. Convert Windows `\` separators to POSIX `/` separators.
  5. Percent-encode URI-sensitive characters (spaces, `#`, `?`, `%`, non-ASCII Unicode) via `urllib.parse.quote(posix_path, safe="/-_.~")` for RFC 3986 / SARIF compliance.
  6. Handle missing/invalid paths safely (raise `ValueError` or map to a safe sentinel only where appropriate without exposing host paths).

### Decision 4: Stable Finding Fingerprints
- Deterministic finding identity computed without timestamps, random UUIDs, absolute paths, or unredacted secrets:
  - `fingerprints["sentinelAi/v1"]` (or `partialFingerprints["primaryLocationLineHash"]` when line/snippet is present, clearly distinguishing a line hash from full finding identity):
    - SHA-256 over canonicalized `(rule_id, normalized_uri, start_line, end_line, sanitized_snippet_or_title)`.
  - Identical findings across repeated scans produce identical fingerprints; moving a finding to a different file or line updates its identity appropriately.
  - `partialFingerprints.primaryLocationLineHash` is populated only when a valid `start_line` and sanitized `snippet` exist.

### Decision 5: Independent Reporting-Layer Redaction Boundary
- Reporting enforces its own shared, tested sanitization boundary (`src/sec_review/reporting/sanitize.py` or inside `formatters.py`) across **all three formats (text, JSON, SARIF)** without mutating original `Finding` or `ScanOutcome` objects:
  - Sanitizes `Finding.title`, `Finding.snippet`, `ScanDiagnostic.message`, and rule metadata/properties against known secret patterns (API keys, tokens, passwords, private key headers) and absolute host path patterns.
  - Regression tests inject secret-like content and host paths into multiple output fields to verify zero leakage across text, JSON, and SARIF.

### Decision 6: Honest SARIF Structural Validation
- `validate_sarif_structure(sarif_doc: dict[str, Any]) -> None` uses Python stdlib only (no new runtime dependencies) to verify:
  - `$schema` and `version == "2.1.0"`, `runs` non-empty list, `tool.driver` (`name`, `semanticVersion`, `rules`), `invocations[0]` (`executionSuccessful`, `toolExecutionNotifications`), `results` (`ruleId` referencing `tool.driver.rules` or valid rule, `level` in `{"error", "warning", "note", "none"}`, `message.text`, `physicalLocation` with valid `artifactLocation.uri` and `region.startLine >= 1` / `endLine >= startLine`), valid JSON serialization, and deterministic output.
  - **Explicitly documented:** This is lightweight structural validation, **not** complete OASIS SARIF 2.1.0 JSON Schema validation (which may be added in CI/dev tooling without adding a runtime dependency).

### Decision 7: Backward Compatibility
- CLI `--format json` preserves `schema_version: "1.0.0"`, `tool_version`, `report`, `diagnostics`, `truncated`, exit codes (`0`, `1`, `2`, `3`), `--min-severity`, `--fail-on`, `--output`/`--force` security behavior, and existing FastAPI behavior unchanged.

---

## 3. Phase Scope
- **Included:** `src/sec_review/reporting/` (`__init__.py`, `formatters.py`, `sarif.py`), CLI delegation to reporting formatters, CLI `--format sarif`, SARIF `toolExecutionNotifications`, strict path normalization, stable fingerprinting, independent redaction boundary, structural validation, comprehensive tests (`tests/test_reporting.py` + `tests/test_cli.py`), and planning doc updates.
- **Excluded:** FastAPI SARIF support, database/persistent storage, GUI/PDF/HTML/CSV reporting, AI-generated remediation, and any new runtime dependencies.

---

## 4. Planned Tests (`tests/test_reporting.py` & `tests/test_cli.py`)
1. Text, JSON (`schema_version: "1.0.0"`), and SARIF 2.1.0 formatting for clean, vulnerable, and empty scans.
2. Strict path normalization: rejects `..`, UNC paths, drive-qualified paths, absolute paths; normalizes Windows `\`, spaces, Unicode, and URI-sensitive characters (`#`, `?`, `%`).
3. Stable fingerprints: identical across repeated runs; changes when file/line changes; no timestamps/UUIDs/secrets.
4. Independent redaction boundary: secret-like values and host paths injected into `Finding.snippet`, `Finding.title`, `ScanDiagnostic.message`, and rule metadata are sanitized across text, JSON, and SARIF without mutating input objects.
5. `toolExecutionNotifications`: diagnostics mapped without fabricating locations; `executionSuccessful` accurate; diagnostics never emitted as `results`.
6. `validate_sarif_structure()`: verifies valid SARIF passes and malformed SARIF (missing version, bad level, broken rule ref, invalid region) fails.
7. Missing/invalid locations handled safely; CLI `--format sarif` (stdout & `--output`) verified; full Phase 1–7 regression (`pytest -v`, `ruff check src tests`).

---

## 6. Implementation Evidence (`feat/phase-8-reporting-sarif`)
- Implemented `src/sec_review/reporting/` (`sanitize.py`, `formatters.py`, `sarif.py`, `__init__.py`) with zero new runtime dependencies.
- Delegated CLI `text`, `json` (`schema_version: "1.0.0"` preserved), and new `--format sarif` in `src/sec_review/cli/main.py` to `sec_review.reporting`; FastAPI remains JSON-only.
- Implemented independent `sanitize_text()` boundary across text, JSON, and SARIF without mutating input `Finding` objects.
- Implemented fail-closed `normalize_artifact_uri()` (rejecting literal, percent-encoded, and double/multi-encoded traversal), deterministic SHA-256 `compute_finding_fingerprint()`, `originalUriBaseIds` (`%SRCROOT%`), `toolExecutionNotifications`, and stdlib-only `validate_sarif_structure()` (including JSON serializability, fingerprint types, rule refs, and `uriBaseId` checks).
- Fixed `P8-002` in `sanitize.py` & `formatters.py` to redact Windows forward-slash drive paths (`C:/...`) and sanitize `Finding.file_path` and `ScanDiagnostic.relative_path` in text/JSON outputs.
- Added 9 tests in `tests/test_reporting.py` and `test_cli_sarif_output_stdout_and_file` in `tests/test_cli.py`.
