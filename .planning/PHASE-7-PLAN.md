# Phase 7: CLI Adapter — Implementation Plan

- **Branch:** `feat/phase-7-cli-adapter` (branched from `feat/phase-6-fastapi-adapter` `148501b`)
- **Status:** Plan updated with refinements — **awaiting implementation authorization**.
- **Dependencies:** Phase 5 (`src/sec_review/engine/`), Phase 1 (`schemas/`, `ingestion/`).
- **Requirements Covered:** `REQ-SEC-01`, `REQ-SEC-03`, `REQ-SEC-04`, `REQ-CLI-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Architecture Decisions

- **CLI Library (`argparse` — Python Standard Library):**
  - `pyproject.toml` has no third-party CLI dependency (`click`/`typer`), and `argparse` provides subcommands, `--help`, `--version`, and strict argument validation with **zero new dependencies**.
- **Package Structure (`src/sec_review/cli/`):**
  - `src/sec_review/cli/__init__.py` — Exports `main` and `build_parser`.
  - `src/sec_review/cli/main.py` — Thin CLI adapter (`build_parser()`, `run_cli(argv)`, `main()`).
  - `pyproject.toml` — Uncomment `[project.scripts]` `sec-review = "sec_review.cli.main:main"`.
- **Delegation to Core Engine:**
  - `sec-review scan <target>` constructs `CollectionConfig` + `ScanConfig` and delegates strictly to `sec_review.engine.scan()`. Zero parsing or rule logic lives in `cli/`.
- **Versioned, Stable JSON Output Contract (`stdout`/`stderr` separation):**
  - Top-level JSON structure (`schema_version: "1.0.0"`):
    ```json
    {
      "schema_version": "1.0.0",
      "tool_version": "0.1.0",
      "report": { "...": "ScanReport fields (redacted snippets, sanitized target)" },
      "diagnostics": [ "..." ],
      "truncated": false
    }
    ```
  - When `--format json` is used, **`stdout` emits pure JSON only** (never mixed with progress or warnings); all errors, warnings, and diagnostics go strictly to `stderr`.

---

## 2. Command Specification & Examples

- `sec-review --help` / `sec-review scan --help`
- `sec-review --version` → prints `sec-review <version>`
- `sec-review scan <target>` with options:
  - `--format {text,json}` (default: `text`)
  - `--output <file>` (optional safe output file; **refuses to overwrite existing files unless `--force` is passed**)
  - `--force` (explicit opt-in to overwrite an existing regular file at `--output`)
  - `--min-severity {critical,high,medium,low,info}` (default: `info`): **Display/report filter** — controls which findings are included in `ScanReport.findings` and displayed/serialized.
  - `--fail-on {critical,high,medium,low,info}` (default: `info`): **Exit-code threshold** — controls whether the CLI exits `1` vs `0` based on reported findings meeting or exceeding this severity.
  - `--enable-rule <ID>` / `--disable-rule <ID>` (repeatable)
  - `--max-files`, `--max-findings`, `--timeout` (bounded positive limits)

**Examples:**
```bash
sec-review scan .
sec-review scan ./my_project --min-severity medium --fail-on high
sec-review scan ./my_project --format json --output report.json --force
```

---

## 3. Deterministic Exit-Code Specification & Precedence

Evaluated in strict precedence order:
1. **`2` — Invalid Input / Configuration / Target Error**: Invalid CLI flags, invalid `ScanConfig`/`CollectionConfig` (`ValueError`), missing/inaccessible target (`FileNotFoundError` / `PermissionError`), or unsafe/existing `--output` path without `--force`.
2. **`3` — Unexpected Execution Failure**: Unhandled runtime/engine error (sanitized message on `stderr`, zero stack traces or secrets).
3. **`1` — Findings Threshold Breached**: Scan succeeded and ≥ 1 reported finding has severity ≥ `--fail-on`.
4. **`0` — Clean / Below Threshold**: Scan succeeded (or `--help`/`--version`) with 0 reported findings meeting `--fail-on`.

---

## 4. Security & Windows 11 Considerations
- **No Code Execution (`REQ-SEC-01`):** Delegates solely to static `engine.scan()`; never invokes `subprocess` or shell commands.
- **Hardened Output-File Handling (`--output` & `--force`):**
  - Rejects symlinks and Windows NTFS junctions (`is_symlink()` / `is_junction()`) on both the output path and its parent components.
  - Rejects directory targets.
  - Refuses accidental overwrite of existing regular files unless `--force` is explicitly provided (`exit 2`).
- **No Secret or Absolute-Path Leakage:** `Finding.snippet` remains redacted; `ScanReport.target` uses a sanitized target label; errors on `stderr` omit stack traces and secrets.
- **Windows 11 Compatibility:** Uses `pathlib.Path` for Windows paths, spaces, and UTF-8 file I/O (`encoding="utf-8"`).

---

## 5. Planned Tests (`tests/test_cli.py`)
1. `--help` and `--version` output and exit code `0`.
2. Clean project scan (`exit 0`, human-readable `text` output).
3. Vulnerable project scan (`exit 1`, redacted secrets in `text` output).
4. `--format json` pure JSON on `stdout` (`schema_version: "1.0.0"`, `tool_version`, `report`, `diagnostics`, `truncated`), with errors/warnings isolated to `stderr` and zero cleartext secrets.
5. Distinct `--min-severity` (display filter) vs `--fail-on` (exit-code threshold) behavior (`exit 0` vs `exit 1`).
6. Deterministic exit-code precedence (`2` for bad args/missing target/permission error, `3` for unexpected engine error, `1` for findings >= threshold, `0` for clean).
7. `--output <file>` safety: refuses overwrite without `--force` (`exit 2`), allows overwrite with `--force`, rejects symlinks/junctions/directories (`exit 2`).
8. Windows 11 path handling (backslashes, spaces in paths).
9. Full regression compatibility with Phases 1–6 (`pytest -v`, `ruff check src tests`).

---

## 7. Implementation Evidence (`feat/phase-7-cli-adapter`)
- Implemented `src/sec_review/cli/main.py` and `__init__.py` using standard-library `argparse` (zero new dependencies).
- Enabled `[project.scripts]` `sec-review = "sec_review.cli.main:main"` in `pyproject.toml`.
- Implemented independent `--min-severity` (display/report filter) and `--fail-on` (exit-code threshold), deterministic exit-code precedence (`2 -> 3 -> 1 -> 0`), versioned JSON (`schema_version: "1.0.0"`) with pure `stdout` and `stderr` diagnostics, and hardened `--output` + `--force`:
  - Without `--force`: exclusive `os.open(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW)` prevents TOCTOU symlink following or silent overwrites.
  - With `--force`: rejects non-regular files (`not is_file()`), writes UTF-8 to a sibling `NamedTemporaryFile` (closed before `os.replace()` for Windows compatibility), and cleans up `.tmp` files on error without truncating the original file.
  - Remaining limitation: cannot prevent all races if an attacker has write/rename control over the parent directory.
- Added 9 unit/integration tests in `tests/test_cli.py` (including atomic overwrite failure/cleanup, special-file rejection, and `O_EXCL` race simulation).
