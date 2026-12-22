# Phase 4: Security Detection Rules — Implementation Plan

- **Branch:** `feat/phase-4-security-rules` (branched from `feat/phase-3-ast-parsing` `99f0d2d`)
- **Status:** Plan drafted — **awaiting review and approval before implementation**.
- **Dependencies:** Phase 2 (`PHASE-2-DESIGN.md`), Phase 3 (`src/sec_review/parsing/`).
- **Requirements Covered:** `REQ-SEC-01`, `REQ-SEC-03`, `REQ-SEC-04`, `REQ-SEC-05`, `REQ-RULE-01`, `REQ-RULE-02`, `REQ-RULE-03`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Rule Architecture (`src/sec_review/rules/`)

1. **`src/sec_review/rules/base.py`**:
   - `RuleMetadata` (frozen dataclass): `rule_id`, `title`, `description`, `severity: Severity`, `confidence: Confidence`, `cwe_id: str | None`, `supported_languages: frozenset[str]`, `remediation: str`, `tags: frozenset[str]`.
   - `BaseRule` (`Protocol`): `metadata: RuleMetadata` and `evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]`.
   - `redact_secret(value: str, prefix_chars: int = 4) -> str` and `redact_line_snippet(line: str, secret_value: str, max_chars: int = 200) -> str`: central redaction helpers ensuring **zero cleartext secrets** ever enter `Finding.snippet` (`REQ-SEC-03`).

2. **`src/sec_review/rules/registry.py`**:
   - `DuplicateRuleError`, `InvalidRuleError`.
   - `RuleRegistry`:
     - `register(rule: BaseRule)`: validates `RuleMetadata` (`rule_id` non-empty, valid `cwe_id` `^CWE-\d+$` if present, non-empty `supported_languages`, callable `evaluate`), rejects duplicates (`DuplicateRuleError`), and rejects invalid rules (`InvalidRuleError`) without corrupting existing registrations.
     - `list_rules(enabled_rules=..., disabled_rules=..., min_severity=...) -> tuple[BaseRule, ...]`: returns rules sorted deterministically by `rule_id`.
     - `discover_builtin_rules() -> RuleRegistry`: explicitly registers all built-in deterministic rules; **never** auto-loads third-party plugins (`REQ-SEC-05`).

---

## 2. Secret Detection Rules (`src/sec_review/rules/secrets.py`)
All secret rules apply to `supported_languages = frozenset({"*"})` (both Python and non-Python text files), use **linear/ReDoS-safe regexes** (no nested quantifiers, bounded line length check e.g. skip or slice lines > `4096` chars if needed, or linear patterns), and **redact** every matched secret in `Finding.snippet`:

| Rule ID | Title | Severity | Confidence | CWE | Scope & Redaction |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`SEC-001`** | Hardcoded API key | `CRITICAL` | `HIGH` | `CWE-798` | Vendor/prefixed API keys (e.g., `sk-...`, `AKIA...`, `AIza...`, `api_key = "..."`), redacted in snippet. |
| **`SEC-002`** | Hardcoded password or secret assignment | `HIGH` | `MEDIUM` | `CWE-798` | Literal string assignments to `password`, `passwd`, `pwd`, `secret`, `db_pass` (excluding empty/placeholder/env lookups), redacted in snippet. |
| **`SEC-003`** | Hardcoded access or bearer token | `CRITICAL` | `HIGH` | `CWE-798` | GitHub/GitLab/Slack/JWT-style tokens (`ghp_...`, `gho_...`, `xoxb-...`, `Bearer <token>`), redacted in snippet. |
| **`SEC-004`** | Embedded private key material | `CRITICAL` | `HIGH` | `CWE-321` | `-----BEGIN ... PRIVATE KEY-----` headers, snippet shows header only with key body redacted. |

---

## 3. AST-Based Python Security Rules (`src/sec_review/rules/python_sinks.py`)
All AST rules target `supported_languages = frozenset({"python"})`, skip files where `parsed_file.ast_tree is None`, and reuse `collect_import_aliases()` + `resolve_call_name()` + `extract_snippet()` from Phase 3 `parsing/`:

| Rule ID | Title | Severity | Confidence | CWE | Detection Logic |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`PY-SINK-001`** | Dynamic code execution (`eval`/`exec`) | `HIGH` | `HIGH` | `CWE-95` | Calls to `eval(...)` or `exec(...)` (including `builtins.eval` / `builtins.exec`). |
| **`PY-SINK-002`** | Dangerous subprocess / shell execution | `HIGH` | `HIGH` | `CWE-78` | `os.system(...)`, `os.popen(...)`, or `subprocess.{run,Popen,call,check_call,check_output}` with `shell=True`. |
| **`PY-SINK-003`** | Unsafe `pickle` deserialization | `HIGH` | `HIGH` | `CWE-502` | `pickle.loads(...)`, `pickle.load(...)`, `_pickle.loads(...)`, `cPickle.loads(...)`. |
| **`PY-SINK-004`** | Unsafe YAML loading | `HIGH` | `HIGH` | `CWE-502` | `yaml.load(...)` without safe `Loader` (`SafeLoader` / `CSafeLoader` / `BaseLoader`) or `yaml.unsafe_load(...)`. |
| **`PY-SINK-005`** | Potential SQL injection via string formatting | `HIGH` | `MEDIUM` | `CWE-89` | `.execute(...)` / `.executemany(...)` whose first argument is an `ast.JoinedStr` (f-string), `%` `ast.BinOp`, `+` `ast.BinOp`, or `.format(...)` call. |
| **`PY-CRYPTO-001`** | Weak cryptographic hash or insecure PRNG | `MEDIUM` | `HIGH` | `CWE-327` | `hashlib.md5(...)`, `hashlib.sha1(...)`, `hashlib.new("md5"|"sha1")`, or `random.{random,randint,choice,randrange}` in security-sensitive contexts (documented clearly). |

---

## 4. Security & Quality Guarantees
- **No Source Execution (`REQ-SEC-01`)**: Rules inspect `ParsedFile.content`, `lines`, and `ast_tree` statically only.
- **No Cleartext Secret Leakage (`REQ-SEC-03`)**: `redact_line_snippet()` masks matched secrets before creating `Finding`.
- **No ReDoS (`REQ-SEC-04`)**: All regexes use anchored/bounded character classes without catastrophic backtracking (`(a+)+`), plus bounded per-line inspection.
- **No Untrusted Plugin Execution (`REQ-SEC-05`)**: `RuleRegistry` only registers built-in deterministic rules by default.
- **Deterministic Findings**: Each rule emits findings sorted by `(file_path, start_line, end_line, rule_id)`.

---

## 5. Planned Tests (`tests/test_rules.py`)
1. **RuleRegistry tests**: registration, duplicate ID rejection (`DuplicateRuleError`), invalid metadata/rule rejection (`InvalidRuleError`), deterministic ordering, and severity/enabled filtering.
2. **Secret rule tests (`SEC-001`–`SEC-004`)**:
   - Positive tests for API keys, passwords, tokens, and private keys.
   - Negative / false-positive tests (env var lookups `os.getenv("API_KEY")`, placeholders like `"changeme"` / `"<API_KEY>"`, public key headers, non-secret variable names).
   - **Secret redaction assertions**: verify cleartext secret values are **absent** from `finding.snippet` and `finding.model_dump_json()`.
   - ReDoS / long-line boundedness test.
3. **Python AST rule tests (`PY-SINK-001`–`005`, `PY-CRYPTO-001`)**:
   - Positive tests (including imported aliases like `import subprocess as sp; sp.run(..., shell=True)`).
   - Negative / false-positive tests (`ast.literal_eval`, `subprocess.run(..., shell=False)`, `yaml.safe_load`, parameterized SQL `cursor.execute("SELECT ... WHERE id = ?", (uid,))`, `hashlib.sha256`, `secrets.token_hex`).
   - False-negative / evasion boundary tests (e.g., `from pickle import loads as p_loads`, `yaml.load(data)` without `Loader`, `hashlib.new("md5", data)`).
   - Graceful handling when `parsed_file.ast_tree is None` (syntax-error Python file still scanned by secret rules, safely skipped by AST rules).

---

## 7. Implementation Evidence (`feat/phase-4-security-rules`)
- Implemented `src/sec_review/rules/` (`base.py`, `registry.py`, `secrets.py`, `python_sinks.py`, `__init__.py`).
- Secret redaction enforced via `redact_secret()` / `redact_line_snippet()` across `SEC-001`–`SEC-004`.
- ReDoS-safe bounded regexes (`MAX_SECRET_LINE_CHARS = 4_096`) and placeholder/env-lookup exclusions implemented.
- PyYAML safe-loading strictly distinguishes `SafeLoader`/`CSafeLoader` from `BaseLoader`/`Loader`/`FullLoader`/`UnsafeLoader`.
- SQL parameterization vs. dynamic construction distinguished; context-aware `usedforsecurity=False` and security-context `random.*` checks implemented in `PY-CRYPTO-001`.
- Added 15 unit tests in `tests/test_rules.py` covering positive, negative, false-positive, evasion, redaction, ReDoS, missing AST, and registry validation.
