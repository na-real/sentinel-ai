# Phase 1: Existing Implementation Security Audit Report

- **Date:** 2026-12-22
- **Branch:** `security/phase-1-audit`
- **Scope:**
  - `src/sec_review/schemas/findings.py` (89 lines)
  - `src/sec_review/ingestion/collector.py` (242 lines)
  - `tests/test_schemas.py` (92 lines)
  - `tests/test_ingestion.py` (145 lines)
- **Baseline Verification (Pre-Audit):**
  - `.\.venv\Scripts\pytest.exe -v`: **13 passed in 1.25s**
  - `.\.venv\Scripts\ruff.exe check src tests`: **All checks passed!**

---

## Executive Summary
The existing foundation (`schemas/` and `ingestion/`) is well-structured and already enforces strong baseline controls (frozen Pydantic models, `CWE-\d+` validation, `followlinks=False`, `resolved.is_relative_to(root)`, TOCTOU-resistant `read(max_file_bytes + 1)`, null-byte binary check, and strict UTF-8 decoding).

However, auditing against the Sentinel AI **Threat Model** (`TB-1`, `TB-2`) and **Requirements** (`REQ-SEC-02`, `REQ-SEC-04`, `REQ-QUAL-01`) identified **6 actionable findings** (0 Critical, 1 High, 3 Medium, 2 Low) primarily around **Windows directory junctions**, **resource exhaustion / unbounded reads**, and **output/config bounds**.

---

## Findings Summary

| ID | Title | Severity | Component | Threat Model | Requirement |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AUD-001** | Unbounded `.gitignore` file read enables memory exhaustion | **MEDIUM** | `collector.py:72-89` | `TB-1` (Ingestion) | `REQ-SEC-04` |
| **AUD-002** | Windows NTFS directory junctions (`is_junction()`) not checked | **HIGH** | `collector.py:116,188,213` | `TB-1` (Ingestion) | `REQ-SEC-02` |
| **AUD-003** | Unbounded `os.walk` traversal & `skipped` growth after `max_files` | **MEDIUM** | `collector.py:228-230` | `TB-1` (Ingestion) | `REQ-SEC-04` |
| **AUD-004** | No total aggregate byte limit (`max_total_bytes`) across collected files | **MEDIUM** | `collector.py:36-44,157` | `TB-1` (Ingestion) | `REQ-SEC-04` |
| **AUD-005** | Binary null-byte check inspects only first 8,192 bytes | **LOW** | `collector.py:149-150` | `TB-1` / `TB-2` | `REQ-SEC-02` |
| **AUD-006** | Unbounded `Finding.snippet` length & unvalidated `CollectionConfig` limits | **LOW** | `findings.py:52`, `collector.py:36` | `TB-2` / `TB-3` | `REQ-SEC-04` |

---

## Detailed Findings

### AUD-001: Unbounded `.gitignore` File Read Enables Memory Exhaustion
- **Severity:** **MEDIUM**
- **Location:** `src/sec_review/ingestion/collector.py:72-89` (`_load_gitignore_patterns`)
- **Threat Model & Requirement:** `TB-1` (Untrusted Repository -> Ingestion), `REQ-SEC-04` (Resource Exhaustion Protections)
- **Evidence:**
  Lines 78–79 read the entire `.gitignore` file into memory via `gitignore_path.read_text(encoding="utf-8", errors="ignore").splitlines()` without checking `st_size` or bounding the read size.
  - *Reproducible Scenario:* An untrusted repository containing a 500 MiB `.gitignore` file bypasses `CollectionConfig.max_file_bytes` (512 KiB) and causes unbounded memory allocation before file collection begins.
- **Proposed Minimal Remediation:**
  - Bound `.gitignore` reads (e.g., `max_gitignore_bytes = 64 * 1024` or `min(config.max_file_bytes, 64 * 1024)`), reading at most `limit + 1` bytes and skipping/truncating with an audit record if exceeded.
- **Proposed Regression Test:**
  - `test_ignores_oversized_gitignore` in `tests/test_ingestion.py`: create a `.gitignore` exceeding the bound and verify `collect_files()` completes without reading the full file or crashing.

---

### AUD-002: Windows NTFS Directory Junctions Not Checked (`is_junction()`)
- **Severity:** **HIGH**
- **Location:** `src/sec_review/ingestion/collector.py:116, 188, 213`
- **Threat Model & Requirement:** `TB-1` (Untrusted Repository -> Ingestion), `REQ-SEC-02` (Symlink/Reparse-Point Rejection)
- **Evidence:**
  `collector.py` checks `file_path.is_symlink()` and `dir_path.is_symlink()`. On Windows (Python 3.12+, verified `hasattr(Path, "is_junction") == True` on Python 3.13.15), NTFS directory junctions (`mklink /J`) return `is_symlink() == False` and require `Path.is_junction()`.
  - *Reproducible Scenario:* A malicious repository on Windows containing an NTFS directory junction pointing to another directory inside `root` (causing directory cycles/duplicate scans) or outside `root` (exposing directory/file names via `SkippedFile` enumeration) is not pruned at line 213.
- **Proposed Minimal Remediation:**
  - Add a small helper `_is_reparse_link(path: Path) -> bool` checking `path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())` (preserving Python 3.11 compatibility where `is_junction` does not exist, since `is_junction` was added in 3.12). Use it at lines 75, 116, 188, and 213.
- **Proposed Regression Test:**
  - `test_skips_junctions` in `tests/test_ingestion.py` (via `monkeypatch` on `Path.is_junction` when available, or real `mklink /J` / `ctypes` if needed, matching the existing `monkeypatch` style in `test_skips_symlinks`).

---

### AUD-003: Unbounded `os.walk` Traversal & `skipped` List Growth After `max_files`
- **Severity:** **MEDIUM**
- **Location:** `src/sec_review/ingestion/collector.py:228-237`
- **Threat Model & Requirement:** `TB-1` (Untrusted Repository -> Ingestion), `REQ-SEC-04` (Resource Exhaustion Protections)
- **Evidence:**
  When `len(collected) >= cfg.max_files`, the loop executes `skipped.append(SkippedFile(..., reason="max_files_limit"))` and `continue`, **without stopping `os.walk`**.
  - *Reproducible Scenario:* A repository with 500,000 files causes `os.walk` to traverse every remaining directory and allocate 498,000 `SkippedFile` objects in memory even though collection stopped at 2,000 files.
- **Proposed Minimal Remediation:**
  - Record a single truncation sentinel (e.g., `SkippedFile(relative_path=".", reason="max_files_limit_reached")` or stop after recording the first `max_files_limit` entry) and clear `dirnames[:] = []` + `break` out of the `os.walk` loop once `len(collected) >= cfg.max_files` and one more file is encountered. (Note: update `test_enforces_max_files_limit` carefully if its assertion expects exact `len(result.skipped) == 3`, or cap `skipped` at a reasonable bound / document the exact behavior.)
- **Proposed Regression Test:**
  - Verify `os.walk` halts promptly once `max_files` is exceeded and does not traverse deeper subdirectories.

---

### AUD-004: No Aggregate Memory Bound (`max_total_bytes`) Across Collected Files
- **Severity:** **MEDIUM**
- **Location:** `src/sec_review/ingestion/collector.py:36-44, 157-161`
- **Threat Model & Requirement:** `TB-1` (Untrusted Repository -> Ingestion), `REQ-SEC-04` (Bounded Memory)
- **Evidence:**
  `CollectionConfig` bounds `max_file_bytes` (512 KiB) and `max_files` (2,000), allowing up to `2,000 * 512 KiB = 1 GiB` of raw UTF-8 strings in `CollectionResult.files` simultaneously.
- **Proposed Minimal Remediation:**
  - Add `max_total_bytes: int = 32 * 1024 * 1024` (32 MiB default, configurable) to `CollectionConfig`. Track cumulative `total_bytes` in `collect_files()` and skip/stop when adding a file would exceed `max_total_bytes` (`reason="max_total_bytes_limit"`).
- **Proposed Regression Test:**
  - `test_enforces_max_total_bytes_limit` in `tests/test_ingestion.py`.

---

### AUD-005: Binary Null-Byte Check Inspects Only First 8,192 Bytes
- **Severity:** **LOW**
- **Location:** `src/sec_review/ingestion/collector.py:149-150`
- **Threat Model & Requirement:** `TB-1` / `TB-2`, `REQ-SEC-02`
- **Evidence:**
  `if b"\x00" in raw[:8192]:` only inspects the first 8 KiB of `raw`. Since `raw` is already bounded to `<= max_file_bytes` (512 KiB), a file with 8 KiB of ASCII text followed by `\x00` bytes passes as text and enters `CollectedFile.content`.
- **Proposed Minimal Remediation:**
  - Check `if b"\x00" in raw:` across the entire bounded buffer `raw` (fast C-level scan in Python `bytes`).
- **Proposed Regression Test:**
  - `test_skips_binary_with_late_null_byte` in `tests/test_ingestion.py`.

---

### AUD-006: Unbounded `Finding.snippet` & Unvalidated `CollectionConfig` Limits
- **Severity:** **LOW**
- **Location:** `src/sec_review/schemas/findings.py:52`, `src/sec_review/ingestion/collector.py:36-44`
- **Threat Model & Requirement:** `TB-2` / `TB-3`, `REQ-SEC-04`
- **Evidence:**
  1. `Finding.snippet` has no `max_length`, so a finding on a 500 KiB single-line file can embed 500 KiB into `ScanReport` JSON/SARIF.
  2. `CollectionConfig` accepts non-positive values (`max_file_bytes <= 0`, `max_files <= 0`) without validation.
- **Proposed Minimal Remediation:**
  1. Add `max_length=2000` (or `4096`) to `Finding.snippet` (or truncate safely in engine/rules).
  2. Add `__post_init__` to `CollectionConfig` validating `max_file_bytes >= 1`, `max_files >= 1`, and `max_total_bytes >= 1`.
- **Proposed Regression Test:**
  - Test `CollectionConfig` rejects `<= 0` limits and `Finding` enforces `snippet` max length.

---

## Verified Controls (No Issues Found)
- **Pydantic `Finding` & `ScanReport` (`findings.py`)**:
  - `frozen=True` prevents post-creation mutation.
  - `str_strip_whitespace=True` + `min_length=1` rejects empty and whitespace-only strings.
  - `cwe_id` regex `^CWE-\d+$` and `end_line >= start_line` validator work as tested.
- **Path Traversal & TOCTOU (`collector.py`)**:
  - `resolved = file_path.resolve(strict=True)` + `resolved.is_relative_to(root)` blocks traversal.
  - `handle.read(config.max_file_bytes + 1)` prevents TOCTOU file-growth bypasses.
  - `raw.decode("utf-8")` strictly rejects non-UTF-8 files.

---

## Remediation Status (Implemented on `security/phase-1-audit`)

| ID | Status | Implementation Evidence | Regression Test(s) |
| :--- | :--- | :--- | :--- |
| **AUD-001** | **FIXED** | Bounded `.gitignore` read (`max_gitignore_bytes=64 KiB`, symlink/junction/containment checks) in `collector.py` | `test_ignores_oversized_gitignore` |
| **AUD-002** | **FIXED** | Added `_is_reparse_or_symlink()` checking `is_symlink()` and `is_junction()` (Python 3.12+ safe) in `collector.py` | `test_skips_junction_when_is_junction_true`, `test_skips_windows_directory_junction` |
| **AUD-003** | **FIXED** | Cleared `dirnames[:]` and halted `os.walk` with bounded `max_skipped_records` after `max_files` in `collector.py` | `test_stops_traversal_after_max_files`, `test_enforces_max_files_limit` |
| **AUD-004** | **FIXED** | Added `max_total_bytes=32 MiB` aggregate accounting in `CollectionConfig` & `collect_files()` | `test_enforces_max_total_bytes_limit` |
| **AUD-005** | **FIXED** | Changed binary null-byte check to scan full bounded buffer `b"\x00" in raw` in `collector.py` | `test_skips_binary_with_late_null_byte_and_preserves_utf8` |
| **AUD-006** | **FIXED** | Added `MAX_SNIPPET_LENGTH=2000` on `Finding.snippet` and `__post_init__` validation on `CollectionConfig` | `test_finding_rejects_oversized_snippet`, `test_rejects_invalid_collection_config` |
