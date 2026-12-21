# Sentinel AI (`sec-review`) — Project Roadmap

> **Status: APPROVED** (10-phase structure approved with security, threat-model, resource-protection, plugin-isolation, AI-separation, supply-chain, and production-readiness amendments).
>
> **Global Regression Gate (applies to every phase):**
> 1. All 13 baseline tests in `tests/test_schemas.py` and `tests/test_ingestion.py` plus all newly added phase tests must pass (`pytest -v`).
> 2. `ruff check src tests` must exit with 0 errors on Python 3.11+.
> 3. Scanned source code is **never** executed (`REQ-SEC-01`).

---

## Phase Overview & Dependencies

```text
Phase 1: Existing Implementation Security Audit
   │
   ▼
Phase 2: Architecture, Threat Model & Design
   │
   ▼
Phase 3: Python AST Parsing
   │
   ▼
Phase 4: Security Detection Rules  (depends on Phase 2, Phase 3)
   │
   ▼
Phase 5: Core Scanning Engine      (depends on Phase 1, Phase 2, Phase 3, Phase 4)
   │
   ├──────────────────┬──────────────────┐
   ▼                  ▼                  ▼
Phase 6: FastAPI   Phase 7: CLI     Phase 8: Reporting & SARIF
(depends on P5)    (depends on P5)  (depends on P5)
   │                  │                  │
   └──────────────────┴──────────────────┘
                      │
                      ▼
           Phase 9: DevSecOps CI/CD & Supply Chain
                      │
                      ▼
     Phase 10: Advanced Features & Production Readiness
```

---

## Phase 1: Existing Implementation Security Audit
- **Goal**: Audit `src/sec_review/schemas/` and `src/sec_review/ingestion/` against the threat model for edge cases, security bypasses, resource-exhaustion gaps, and Windows/POSIX path portability.
- **Dependencies**: None (baseline codebase).
- **Requirements Covered**: `REQ-SEC-01`, `REQ-SEC-02`, `REQ-QUAL-01`, `REQ-QUAL-02`.
- **Scope**:
  - Audit `collector.py` for `.gitignore` edge cases, Windows symlink/junction/reparse-point handling, `os.walk` error handling, and `max_file_bytes` / `max_files` / memory bounds.
  - Audit `findings.py` for schema validation gaps, snippet redaction readiness, and JSON serialization safety.
  - Document findings and remediate verified gaps with targeted regression tests.
- **Acceptance Criteria**:
  1. Written audit report in `.planning/` covering all reviewed controls and threat-model boundaries (`TB-1`).
  2. Every discovered security or correctness issue has a fix and targeted regression test.
  3. All 13+ tests pass (`pytest -v`) and `ruff check src tests` passes with 0 errors.

## Phase 2: Architecture, Threat Model & Design
- **Goal**: Finalize the formal threat model and define typed interfaces for `parsing/`, `rules/`, `engine/`, `api/`, `cli/`, and `reporting/`, enforcing plugin isolation, optional/separate AI boundaries, and resource limits.
- **Dependencies**: Phase 1.
- **Requirements Covered**: `REQ-SEC-01`, `REQ-SEC-04`, `REQ-SEC-05`, `REQ-SEC-06`, `REQ-QUAL-01`, `REQ-QUAL-02`.
- **Scope**:
  - Document formal threat model (trust boundaries `TB-1`–`TB-5`, attacker capabilities, attack surfaces, security assumptions).
  - Design `ParsedFile` / `ParseResult`, `BaseRule` / `RuleRegistry`, `ScanConfig` (timeouts, memory/size bounds), and isolated third-party rule plugin contract.
  - Define explicit separation contract keeping optional AI-assisted analysis disabled by default and isolated from deterministic detection.
  - Define API security design (request limits, auth hooks, rate limiting, safe temp-file handling) and CLI exit-code semantics.
- **Acceptance Criteria**:
  1. Formal threat model and architecture specification documented in `.planning/`.
  2. All module boundaries have explicit Python 3.11+ typing contracts, resource-limit defaults, and plugin-isolation rules.
  3. All 13+ tests pass (`pytest -v`) and `ruff check src tests` passes with 0 errors.

## Phase 3: Python AST Parsing
- **Goal**: Implement `src/sec_review/parsing/` ("parse once, analyze with many rules") with strict static-only guarantees and pathological input protections.
- **Dependencies**: Phase 2.
- **Requirements Covered**: `REQ-SEC-01`, `REQ-SEC-04`, `REQ-PARSE-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.
- **Scope**:
  - Implement `ast.parse` wrapper (strictly static; zero code execution) with `SyntaxError` and `RecursionError` capture for deeply nested/pathological inputs.
  - Enforce bounded parsing timeouts/size guards and provide helpers for qualified call resolution, import aliases, line spans, and bounded snippet extraction.
  - Handle non-Python files cleanly without failing the pipeline.
- **Acceptance Criteria**:
  1. `src/sec_review/parsing/` parses valid Python 3.11+ files once into reusable AST contexts.
  2. Pathological inputs (`SyntaxError`, deep nesting / `RecursionError`) are gracefully captured as diagnostics without crashing.
  3. Unit tests cover valid AST extraction, alias resolution, and pathological inputs; full regression suite + `ruff check` pass.

## Phase 4: Security Detection Rules
- **Goal**: Implement deterministic secret and Python AST sink rules in `src/sec_review/rules/` with mandatory secret redaction, ReDoS safety, and false-positive/false-negative test coverage.
- **Dependencies**: Phase 2, Phase 3.
- **Requirements Covered**: `REQ-SEC-01`, `REQ-SEC-03`, `REQ-SEC-04`, `REQ-RULE-01`, `REQ-RULE-02`, `REQ-RULE-03`, `REQ-QUAL-02`.
- **Scope**:
  - **Secret rules**: hardcoded API keys, tokens, private keys, and credentials using linear/ReDoS-safe patterns with mandatory secret redaction in `Finding.snippet`.
  - **Python AST sink rules**: `eval`/`exec`, `subprocess` with `shell=True`, `os.system`, unsafe deserialization (`pickle`, `yaml.load`), SQL string formatting, and weak crypto.
  - **False-positive & false-negative test suite**: verify benign code does not trigger and vulnerable/common evasion patterns are caught.
- **Acceptance Criteria**:
  1. Every rule emits valid `Finding` instances with `cwe_id`, `remediation`, and **redacted** secret snippets (zero cleartext secret leakage).
  2. Every rule has dedicated true-positive, false-positive, and false-negative tests.
  3. Full regression suite + `ruff check` pass.

## Phase 5: Core Scanning Engine
- **Goal**: Implement `src/sec_review/engine/` orchestrating `ingest -> parse -> rules -> report` with timeouts, bounded memory, error isolation, and isolated plugin execution boundaries.
- **Dependencies**: Phase 1, Phase 2, Phase 3, Phase 4.
- **Requirements Covered**: `REQ-SEC-01`, `REQ-SEC-03`, `REQ-SEC-04`, `REQ-SEC-05`, `REQ-ENG-01`, `REQ-QUAL-02`.
- **Scope**:
  - Implement `scan(target, config)` with deterministic finding ordering, accurate `files_scanned` / `files_skipped` counts, per-file/total scan timeouts, and redacted logging.
  - Implement isolated third-party rule plugin boundary (opt-in loading, exception/timeout containment).
- **Acceptance Criteria**:
  1. Integration tests verify end-to-end scanning of vulnerable and clean fixture repos, timeout enforcement, and isolated rule/plugin failure handling.
  2. Secret values remain redacted across `ScanReport` and engine logs.
  3. Full regression suite + `ruff check` pass.

## Phase 6: FastAPI Adapter
- **Goal**: Implement `src/sec_review/api/` as a thin, hardened HTTP adapter over the core engine.
- **Dependencies**: Phase 5.
- **Requirements Covered**: `REQ-SEC-03`, `REQ-SEC-04`, `REQ-SEC-07`, `REQ-API-01`, `REQ-QUAL-02`.
- **Scope**:
  - Implement `/health` and `/scan` endpoints returning `ScanReport` JSON.
  - Enforce request payload/size limits, authentication hook/middleware considerations, rate limiting, safe temporary-file handling with guaranteed cleanup, and sanitized error responses.
- **Acceptance Criteria**:
  1. `httpx`/`TestClient` tests verify `/health`, `/scan`, oversized request rejection, rate-limit/auth behavior, and safe temp-file cleanup.
  2. API layer contains zero duplicated parsing/rule logic and leaks no cleartext secrets or internal stack traces.
  3. Full regression suite + `ruff check` pass.

## Phase 7: CLI Adapter
- **Goal**: Implement `src/sec_review/cli/` and enable the `sec-review` entrypoint in `pyproject.toml`.
- **Dependencies**: Phase 5.
- **Requirements Covered**: `REQ-SEC-03`, `REQ-CLI-01`, `REQ-QUAL-02`.
- **Scope**:
  - Implement `sec_review/cli/main.py` supporting target path, output formats (`text`, `json`), `--fail-on <severity>`, and deterministic exit codes.
  - Uncomment and verify `[project.scripts]` `sec-review = "sec_review.cli.main:main"` in `pyproject.toml`.
- **Acceptance Criteria**:
  1. `sec-review <target>` executes cleanly with deterministic exit codes and redacted output.
  2. CLI tests verify argument parsing, output formats, and exit-code thresholds.
  3. Full regression suite + `ruff check` pass.

## Phase 8: Reporting & SARIF
- **Goal**: Implement SARIF v2.1.0 and structured report formatters with secret redaction across all outputs.
- **Dependencies**: Phase 5 (integrates with Phase 6 & Phase 7).
- **Requirements Covered**: `REQ-SEC-03`, `REQ-REP-01`, `REQ-QUAL-02`.
- **Scope**:
  - Implement `src/sec_review/reporting/` with SARIF v2.1.0 serializer (`$schema`, `version: "2.1.0"`, `runs`, `tool.driver.rules`, `results` with `physicalLocation`).
  - Wire `--format sarif` into CLI and verify secret redaction in SARIF/JSON/text outputs.
- **Acceptance Criteria**:
  1. Generated SARIF validates against SARIF v2.1.0 structural requirements and contains zero unredacted secrets.
  2. Unit tests verify SARIF, JSON, and text formatters against sample `ScanReport` objects.
  3. Full regression suite + `ruff check` pass.

## Phase 9: DevSecOps CI/CD & Supply Chain
- **Goal**: Establish automated CI/CD and software supply-chain security controls.
- **Dependencies**: Phase 6, Phase 7, Phase 8.
- **Requirements Covered**: `REQ-SEC-08`, `REQ-CICD-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.
- **Scope**:
  - Add GitHub Actions workflows with **immutable SHA-pinned action references** running `ruff check`, `pytest` across Python 3.11/3.12/3.13, dependency vulnerability auditing, SBOM generation (CycloneDX/SPDX), and `sec-review` self-scan with SARIF output.
  - Verify package build (`pip install -e .` / wheel build).
- **Acceptance Criteria**:
  1. All GitHub Actions references are pinned to immutable commit SHAs (no floating `@v*` tags).
  2. CI workflow covers lint, Python 3.11–3.13 test matrix, dependency audit, SBOM generation, and self-scan SARIF.
  3. Full regression suite + `ruff check` pass locally.

## Phase 10: Advanced Features & Production Readiness
- **Goal**: Add optional advanced features (inline suppressions, project config, optional/separate AI-assisted analysis hook if enabled) and complete formal production-readiness verification.
- **Dependencies**: Phase 9.
- **Requirements Covered**: `REQ-SEC-01`–`REQ-SEC-08`, `REQ-REL-01`, `REQ-QUAL-02`.
- **Scope**:
  - Implement auditable inline suppression comments and project config loading (`.sec-review.toml` / `pyproject.toml`), plus optional/disabled-by-default AI analysis interface strictly isolated from deterministic rules.
  - Execute **Production-Readiness Verification**: security checklist sign-off, resource-exhaustion/timeout stress tests, supply-chain/SBOM verification, documentation accuracy review, and final release checklist.
- **Acceptance Criteria**:
  1. Production-readiness verification report completed and signed off in `.planning/`.
  2. All advanced features (config, suppressions, optional AI boundary) have full unit/integration tests.
  3. Full regression suite + `ruff check` pass with 0 errors.
