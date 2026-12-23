# Phase 5: Core Scanning Engine — Implementation Plan

- **Branch:** `feat/phase-5-core-engine` (branched from `feat/phase-4-security-rules` `85c7d9f`)
- **Status:** Plan drafted — **awaiting review and approval before implementation**.
- **Dependencies:** Phase 1 (`ingestion/`, `schemas/`), Phase 2 (`PHASE-2-DESIGN.md`), Phase 3 (`parsing/`), Phase 4 (`rules/`).
- **Requirements Covered:** `REQ-SEC-01`, `REQ-SEC-03`, `REQ-SEC-04`, `REQ-SEC-05`, `REQ-ENG-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Planned Modules (`src/sec_review/engine/`)
1. **`src/sec_review/engine/config.py`**:
   - `ScanConfig`: `target`, `collection` (`CollectionConfig`), `parse` (`ParseConfig`), `enabled_rules`, `disabled_rules`, `min_severity`, `per_file_timeout_seconds`, `total_scan_timeout_seconds`, `max_findings`, `enable_plugins=False`, `enable_ai_review=False`, with `__post_init__` validation (`> 0` / `>= 1`).
   - `ScanDiagnostic`: sanitized diagnostic record (`stage`, `relative_path`, `rule_id`, `message` — zero host paths or secrets).
   - `ScanOutcome` (or `ScanResult`): `report: ScanReport`, `diagnostics: tuple[ScanDiagnostic, ...]`, `truncated: bool`.
2. **`src/sec_review/engine/scanner.py`**:
   - `scan(config: ScanConfig, *, registry: RuleRegistry | None = None) -> ScanOutcome` (plus `scan_target(target, ...)` convenience wrapper returning `ScanReport` or `ScanOutcome`).
   - Orchestrates `collect_files() -> parse_files() -> evaluate rules -> ScanReport`.
   - Enforces language filtering (`"*"` or matching `parsed_file.language`), `per_file_timeout_seconds`, `total_scan_timeout_seconds`, `max_findings` cap, and deterministic finding ordering `(severity_rank_desc, file_path, start_line, end_line, rule_id)`.
   - **Fault isolation**: catches rule exceptions/timeouts into sanitized `ScanDiagnostic` without crashing the scan; propagates `MemoryError`.
   - **Plugin isolation boundary (`REQ-SEC-05`)**: explicit opt-in `enable_plugins=False` guard (no third-party plugins loaded unless explicitly enabled and wrapped in the same fault/timeout isolation).
   - **AI separation (`REQ-SEC-06`)**: `enable_ai_review=False` guard; deterministic pipeline never depends on AI.
3. **`src/sec_review/engine/__init__.py`**: Clean public exports.

## 2. Planned Tests (`tests/test_engine.py`)
- End-to-end vulnerable & clean fixture repo scans verifying `ScanReport` counts (`files_scanned`, `files_skipped`, `total_findings`, `severity_counts`) and deterministic ordering.
- Rule filtering (`enabled_rules`, `disabled_rules`, `min_severity`) and `max_findings` truncation.
- Fault isolation: a raising rule or timed-out scan does not crash other rules/files and produces sanitized `ScanDiagnostic` without leaking host paths or secrets.
- Secret redaction verified in final `ScanReport` JSON.
- `ScanConfig` validation and `enable_plugins=False` / `enable_ai_review=False` defaults.

## 4. Implementation Evidence (`feat/phase-5-core-engine`)
- Implemented `src/sec_review/engine/config.py`, `scanner.py`, and `__init__.py`.
- Honest cooperative monotonic deadline model (`per_file_timeout_seconds`, `total_scan_timeout_seconds`) documented without claiming preemptive thread termination.
- Fault isolation for parser and rule failures with sanitized, bounded `ScanDiagnostic` records (`max_diagnostics`).
- Deterministic deduplication, severity/location sorting, and `max_findings` capping.
- `enable_plugins=False` and `enable_ai_review=False` enforced by default.
- Added 6 end-to-end tests in `tests/test_engine.py` covering vulnerable/clean repos, filtering, caps, fault isolation, cooperative timeouts, and resource boundaries.
