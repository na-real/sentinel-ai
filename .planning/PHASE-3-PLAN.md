# Phase 3: Python AST Parsing — Implementation Plan

- **Branch:** `feat/phase-3-ast-parsing` (branched from `architecture/phase-2-design` `dbb7720`)
- **Status:** Plan drafted — **awaiting review and approval before implementation**.
- **Dependencies:** Phase 2 (`PHASE-2-DESIGN.md`), Phase 1 (`ingestion/`, `schemas/`).
- **Requirements Covered:** `REQ-SEC-01`, `REQ-SEC-04`, `REQ-PARSE-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Planned Modules (`src/sec_review/parsing/`)
1. **`src/sec_review/parsing/models.py`**:
   - `ParseStatus` (`StrEnum`: `parsed`, `syntax_error`, `recursion_error`, `skipped_non_python`, `oversized_input`, `encoding_error`)
   - `SourceLocationMetadata` (`line_count`, `size_bytes`, `encoding`)
   - `ParseDiagnostic` (`relative_path`, `status`, `message`, `line`, `offset`) — sanitized, zero host paths or raw secret content.
   - `ParsedFile` (`relative_path`, `language`, `content`, `lines`, `ast_tree`, `parse_status`, `syntax_error`, `source_metadata`)
   - `ParseResult` (`files: tuple[ParsedFile, ...]`, `diagnostics: tuple[ParseDiagnostic, ...]`)
   - `ParseConfig` (`max_parse_bytes: int = 512 * 1024`, `max_ast_depth: int = 250`, `max_snippet_chars: int = 2000`) with `__post_init__` validation (`>= 1`).
2. **`src/sec_review/parsing/parser.py`**:
   - `detect_language(relative_path: str) -> str` (`.py`, `.pyi` → `"python"`; otherwise `"text"`).
   - `parse_file(collected: CollectedFile, config: ParseConfig | None = None) -> ParsedFile`:
     - Strictly static (`ast.parse(..., filename=collected.relative_path, type_comments=False)`); **never** executes or imports scanned code.
     - Enforces `max_parse_bytes` and AST depth/recursion protection (`_check_ast_depth` or bounded recursion guard) catching `SyntaxError`, `RecursionError`, `MemoryError`, and `ValueError` (e.g., null bytes / encoding edge cases).
     - Non-Python files return `ParsedFile(..., ast_tree=None, parse_status=ParseStatus.SKIPPED_NON_PYTHON)` so text/secret rules can still inspect `content` and `lines`.
   - `parse_files(files: Sequence[CollectedFile], config: ParseConfig | None = None) -> ParseResult`:
     - Deterministic ordering by `relative_path` (preserving/sorting deterministically).
     - Complete per-file fault isolation: one malformed/pathological file never aborts parsing of other files.
3. **`src/sec_review/parsing/helpers.py`**:
   - Source location & snippet extraction: `extract_snippet(parsed_file, start_line, end_line, max_chars=2000) -> str` (1-based line bounds, safe clamping, bounded output).
   - AST resolution helpers: `collect_import_aliases(ast_tree) -> dict[str, str]` and `resolve_call_name(node: ast.Call, aliases: dict[str, str]) -> str | None` (resolves `eval`, `os.system`, `subprocess.run`, `from subprocess import run as r` → `"subprocess.run"`, etc.).
4. **`src/sec_review/parsing/__init__.py`**:
   - Clean public exports matching Phase 2 contracts.

---

## 2. Planned Tests (`tests/test_parsing.py`)
1. **Valid Python AST & determinism**: parses valid Python 3.11+ syntax once, produces identical `ParsedFile` / `ast_tree` across repeated runs, and pre-splits `lines` accurately.
2. **Import alias & call resolution**: resolves direct calls, attribute calls, and `import ... as ...` / `from ... import ... as ...` aliases.
3. **Accurate source location & bounded snippet extraction**: `extract_snippet()` handles single-line, multi-line, out-of-bounds clamping, and `max_chars` truncation.
4. **Error isolation (`SyntaxError`)**: malformed Python file produces `ParseStatus.SYNTAX_ERROR` with `ParseDiagnostic(line, offset, message)` while valid sibling files still parse cleanly.
5. **Pathological / deeply nested input (`RecursionError` / depth guard)**: deeply nested expressions (e.g., `((((...))))` or nested `if`/`list`) are safely caught as `ParseStatus.RECURSION_ERROR` without crashing.
6. **Empty files & whitespace-only files**: empty `.py` files parse cleanly with `line_count=0` / `ast.Module(body=[])`.
7. **Encoding edge cases**: UTF-8 BOM (`\ufeff`), multi-byte Unicode, and embedded null-byte / `ValueError` handling.
8. **Oversized input guard**: `CollectedFile` exceeding `ParseConfig.max_parse_bytes` is safely recorded as `ParseStatus.OVERSIZED_INPUT` without calling `ast.parse`.
9. **Non-Python files**: `.md` / `.txt` / `.json` files return `ParseStatus.SKIPPED_NON_PYTHON` with `content` and `lines` intact.
10. **No code execution invariant**: verify top-level side-effect code (e.g. `raise RuntimeError("executed")` or file-write calls) in scanned input is never executed during parsing.

---

## 4. Implementation Evidence (`feat/phase-3-ast-parsing`)
- Implemented `src/sec_review/parsing/models.py`, `parser.py`, `helpers.py`, and `__init__.py`.
- Iterative `_exceeds_max_ast_depth()` guards against deep ASTs without Python call-stack recursion.
- `MemoryError` is explicitly propagated (`except MemoryError: raise`) rather than masked.
- UTF-8 BOM (`\ufeff`), null bytes (`\x00`), and invalid UTF-8 surrogates are explicitly handled.
- Conservative syntactic import-alias & call-name resolution implemented in `helpers.py`.
- Added 10 unit/edge-case tests in `tests/test_parsing.py`; all Phase 1 tests remain untouched and passing.
