# Sentinel AI (`sec-review`) — Requirements

## 1. Security & Threat-Model Requirements
- **REQ-SEC-01 (No Code Execution)**: Scanned source code must **never** be executed, imported, `eval()`ed, or `exec()`ed under any circumstances; all analysis must remain strictly static.
- **REQ-SEC-02 (Ingestion Boundary)**: File ingestion must enforce symlink/reparse-point rejection, path-traversal containment, file-size/count limits, binary detection, and strict UTF-8 decoding (audited in Phase 1).
- **REQ-SEC-03 (Secret Redaction)**: Sensitive values (API keys, tokens, passwords, private keys) must be redacted in `Finding.snippet`, application logs, console output, API responses, and SARIF reports.
- **REQ-SEC-04 (Resource Exhaustion Protections)**: Parsing, rule evaluation, and engine orchestration must enforce scan timeouts (per-file and total scan), bounded memory usage, and pathological input handling (deep AST recursion limits, ReDoS-safe regexes/timeouts).
- **REQ-SEC-05 (Plugin Isolation)**: Any third-party rule plugin mechanism must be opt-in and isolated from the trusted scanning engine (strict interface boundary, error/timeout containment, no unrestricted engine state mutation).
- **REQ-SEC-06 (AI Separation)**: Any AI-assisted analysis must be strictly optional, disabled by default, and architecturally separate from deterministic security detection.
- **REQ-SEC-07 (API Security)**: FastAPI endpoints must enforce request size/payload limits, authentication/authorization considerations, rate limiting, safe temporary-file handling (if uploads/temp dirs are used), and sanitized error responses.
- **REQ-SEC-08 (Supply-Chain Security)**: CI/CD and releases must use immutable GitHub Action references (pinned to full commit SHAs), automated dependency vulnerability auditing, and SBOM generation.

## 2. Functional Requirements
- **REQ-PARSE-01**: Parse Python files once per scan into an immutable/reusable AST context (`parsing/`), gracefully handling `SyntaxError` and `RecursionError` without crashing the scan.
- **REQ-RULE-01**: Provide deterministic secret-detection rules (API keys, cloud/service tokens, private keys, hardcoded credentials) emitting canonical `Finding` objects with redacted snippets.
- **REQ-RULE-02**: Provide deterministic Python AST sink rules (`eval`/`exec`, `subprocess` with `shell=True`, `os.system`, unsafe deserialization, SQL injection patterns, weak cryptography) with CWE mappings and remediation guidance.
- **REQ-RULE-03**: Every security rule must be verified with both **false-positive** (benign code) and **false-negative** (vulnerable/evasion patterns) test cases.
- **REQ-ENG-01**: Orchestrate `ingest -> parse -> rules -> report` in `engine/`, producing a deterministic `ScanReport` with accurate `files_scanned` / `files_skipped` counts and timeout/error isolation.
- **REQ-API-01**: Expose a thin FastAPI adapter (`api/`) with `/health` and `/scan` endpoints returning `ScanReport` JSON.
- **REQ-CLI-01**: Expose a thin CLI adapter (`cli/`) wired to `sec-review` in `pyproject.toml`, supporting target path, output formats, and severity-based exit codes.
- **REQ-REP-01**: Support structured reporting including SARIF v2.1.0 export for code-scanning integration, plus human-readable console and JSON output.

## 3. Quality, Compatibility & Release Requirements
- **REQ-QUAL-01**: Maintain Python `>=3.11` compatibility across all modules.
- **REQ-QUAL-02**: Preserve all 13 existing tests in `tests/test_schemas.py` and `tests/test_ingestion.py` and require full regression testing (`pytest -v`) and linting (`ruff check src tests`) after every implementation phase.
- **REQ-CICD-01**: Provide automated CI/CD workflows (lint, multi-version Python test matrix, dependency audit, SBOM generation, self-scan SARIF).
- **REQ-REL-01**: Complete formal production-readiness verification (security checklist, resource limits, documentation, regression verification) before final release.
