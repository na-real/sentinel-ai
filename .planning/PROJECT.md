# Sentinel AI (`sec-review`) — Project Overview

## Vision
Sentinel AI (`sec-review`) is a modular Python static analysis and security code-review platform built with a **Core Engine + Thin Adapters** architecture. It treats all scanned repositories as untrusted input, parses source code once into a reusable AST representation, evaluates deterministic security rules, and emits canonical findings via CLI, REST API, and CI/CD-ready formats (including SARIF).

Optional AI-assisted analysis, if added in future extensions, is strictly opt-in and architecturally separate from the deterministic security detection core.

## Formal Threat Model

### Trust Boundaries
1. **TB-1: Untrusted Target Repository -> Ingestion Layer (`ingestion/`)**
   - Everything inside a scanned target directory or archive is untrusted.
2. **TB-2: Untrusted Source Content -> Parsing & Deterministic Rules (`parsing/`, `rules/`)**
   - Valid UTF-8 text files may still contain pathological syntax, deeply nested ASTs, or ReDoS payloads.
3. **TB-3: Untrusted External Callers -> Thin Adapters (`api/`, `cli/`)**
   - HTTP clients and CLI invocations may supply malformed paths, oversized requests, or abusive scan frequencies.
4. **TB-4: Core Engine -> Third-Party Rule Plugins**
   - Third-party/community rule plugins are untrusted extensions and must remain isolated from the trusted scanning engine.
5. **TB-5: Deterministic Core -> Optional AI-Assisted Analysis**
   - Any optional AI reviewer is an untrusted/non-deterministic enrichment layer, strictly separated from deterministic rules and never trusted for boundary enforcement.

### Attacker Capabilities & Attack Surfaces
- **Filesystem / Ingestion Surface**: Symlink escapes, Windows junction/reparse-point escapes, `..` path traversal, TOCTOU file growth, binary/null-byte payloads, and massive file counts.
- **Parser / Rule Surface**: Pathological Python ASTs (`RecursionError` / deep nesting), ReDoS (catastrophic regex backtracking), huge single-line files, and evasion/obfuscation attempts.
- **API / Adapter Surface**: Unauthenticated access, request flooding (DoS), oversized payloads, unsafe temporary-file handling, and host-path/stack-trace leakage.
- **Supply-Chain Surface**: Compromised transitive dependencies, mutable GitHub Action tags, and unverified build artifacts.
- **Output / Logging Surface**: Cleartext secret leakage in `Finding.snippet`, application logs, JSON responses, or SARIF reports.

### Security Assumptions & Non-Negotiable Invariants
- **No Code Execution**: Scanned source code is **never** executed, imported, `eval()`ed, or `exec()`ed.
- **Secret Redaction**: Detected secrets must be redacted before leaving the rule/engine boundary (in findings, logs, and reports).
- **Resource Boundedness**: Scans enforce bounded file sizes, file counts, memory usage, and execution timeouts.

## Current Implementation Baseline (Verified)
- **Python Compatibility**: `requires-python >= 3.11` (verified on Python 3.13.15 in `.venv`).
- **Package & Build**: `pyproject.toml` (`sec-review` v0.1.0, `setuptools>=68.0`, `src/` layout).
- **Dependencies**:
  - Runtime: `pydantic>=2.7,<3.0`, `fastapi>=0.111,<1.0`, `uvicorn>=0.30,<1.0`.
  - Dev: `pytest>=8.0`, `httpx>=0.27`, `ruff>=0.4` (`line-length = 100`, `target-version = "py311"`, lint rules `E`, `F`, `I`, `UP`, `B`).
  - CLI entrypoint (`sec-review = "sec_review.cli.main:main"`) is declared as a commented placeholder in `pyproject.toml` until `src/sec_review/cli/main.py` is implemented.
- **Canonical Data Contracts (`src/sec_review/schemas/findings.py`)**:
  - `Severity` (`StrEnum`: `critical`, `high`, `medium`, `low`, `info`) and `Confidence` (`StrEnum`: `high`, `medium`, `low`).
  - `Finding` (frozen Pydantic `BaseModel` with `str_strip_whitespace=True`, `cwe_id` regex `^CWE-\d+$`, line-range validator ensuring `end_line >= start_line`, `snippet`, `remediation`).
  - `ScanReport` (Pydantic `BaseModel` with `scan_id`, `target`, `started_at`, `files_scanned`, `files_skipped`, `findings`, and computed fields `total_findings` and `severity_counts`).
- **Safe File Ingestion (`src/sec_review/ingestion/collector.py`)**:
  - Security Boundary #1 for untrusted repositories via `collect_files()` and `CollectionConfig` (`max_file_bytes=512 KiB`, `max_files=2000`, `ignored_dirs`, `allowed_extensions`, `respect_gitignore=True`).
  - Enforces symlink rejection (`followlinks=False`), path-traversal containment (`resolved.is_relative_to(root)`), TOCTOU-resistant size checks (`read(max_file_bytes + 1)`), binary null-byte detection (`\x00` in first 8192 bytes), strict UTF-8 decoding, and `.gitignore` filtering.
  - Produces `CollectionResult` with `CollectedFile` and `SkippedFile` audit records.
- **Existing Test Suite (`tests/`)**:
  - **13/13 passing tests**:
    - `tests/test_schemas.py` (4 tests): valid `Finding`, inverted line range rejection, malformed `cwe_id` rejection, `ScanReport` computed summary.
    - `tests/test_ingestion.py` (9 tests): POSIX relative paths, ignored directory pruning, `.gitignore` patterns, oversized files, binary/non-UTF-8 files, `max_files` limit, symlink skipping, path traversal blocking, single-file & missing-target handling.

## Planned Architecture (from `README.md`)
- `src/sec_review/schemas/` — Canonical Pydantic data contracts (implemented)
- `src/sec_review/ingestion/` — Safe file discovery and boundary guards (implemented)
- `src/sec_review/parsing/` — AST parsing layer (parse once, analyze with many rules)
- `src/sec_review/rules/` — Deterministic security detectors (secrets & Python sinks)
- `src/sec_review/engine/` — Orchestration pipeline (`ingest -> parse -> rules -> report`)
- `src/sec_review/api/` — FastAPI thin adapter
- `src/sec_review/cli/` — CLI thin adapter
- `src/sec_review/reporting/` — SARIF v2.1.0 and structured report formatters

## Git & Commit Management Policy
- Workflow: `Inspect -> Plan -> Implement -> Test -> Review Diff -> Commit -> Verify`.
- Keep `.planning/` changes separate from `src/` implementation commits.
- Use conventional commit messages and obtain explicit user approval before committing.
- Never commit failing/unverified code, secrets, or unrelated files; never force-push or rewrite shared history.
