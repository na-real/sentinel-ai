# Phase 2: Architecture, Threat Model & Design Specification

- **Branch:** `architecture/phase-2-design`
- **Status:** Drafted for review and approval (no `parsing/`, `rules/`, `engine/`, `api/`, `cli/`, or `reporting/` implementation started).
- **Baseline Preserved:** `src/sec_review/schemas/findings.py` & `src/sec_review/ingestion/collector.py` (Phase 1 hardened).

---

## 1. End-to-End Data Flow & Module Interfaces

```text
  [Target Path / HTTP Request]
               │
               ▼
  ┌──────────────────────────┐
  │  Adapters (Thin Layer)   │  cli/main.py  |  api/app.py
  │  - Arg/HTTP validation   │  (Auth, Rate Limit, Payload Cap, Safe Temp Cleanup)
  └────────────┬─────────────┘
               │ ScanConfig
               ▼
  ┌──────────────────────────┐
  │  Engine (engine/)        │  scan(config: ScanConfig) -> ScanOutput
  │  - Timeout & budget ctrl │
  │  - Error isolation       │
  └──┬─────────┬──────────┬──┘
     │         │          │
     ▼         ▼          ▼
  Ingestion  Parsing    Rules
  (Phase 1)  (Phase 3)  (Phase 4)
  collect_   parse_     RuleRegistry
  files()    files()    BaseRule.evaluate()
     │         │          │
     └─────────┴──────────┘
               │ ScanReport (canonical Finding list, redacted snippets)
               ▼
  ┌──────────────────────────┐
  │  Reporting (reporting/)  │  JSON | SARIF v2.1.0 | Console Text
  └──────────────────────────┘
```

### Interface Boundaries
| Module | Input Contract | Output Contract | Responsibility |
| :--- | :--- | :--- | :--- |
| **`ingestion/`** | `target: str \| Path`, `CollectionConfig` | `CollectionResult` (`CollectedFile`, `SkippedFile`) | Safe bounded UTF-8 file discovery (`TB-1`). |
| **`parsing/`** | `tuple[CollectedFile, ...]` | `ParseResult` (`ParsedFile`, `ParseDiagnostic`) | Parse Python files once into AST; capture syntax/recursion errors (`TB-2`). |
| **`rules/`** | `ParsedFile`, `RuleRegistry` | `Sequence[Finding]` (redacted snippets) | Deterministic static detectors (secrets & Python AST sinks). |
| **`engine/`** | `ScanConfig` | `ScanReport` + `tuple[ScanDiagnostic, ...]` | Orchestrate `ingest -> parse -> rules -> report` with timeouts & isolation. |
| **`reporting/`** | `ScanReport` | `str` (SARIF v2.1.0 / JSON / Text) | Deterministic formatting; never emit unredacted secrets. |
| **`api/`** | HTTP `/health`, `/scan` | JSON (`ScanReport` / sanitized error) | Thin HTTP adapter with size, auth, rate-limit, and temp-file guards (`TB-3`). |
| **`cli/`** | CLI args (`target`, `--format`, `--fail-on`) | Exit code (`0`, `1`, `2`) + stdout | Thin CLI adapter wired to `sec-review` entrypoint. |

---

## 2. Core Data Contracts (Python 3.11+ Typing)

### 2.1 `ParsedFile` Contract (`src/sec_review/parsing/models.py`)
```python
class ParseStatus(StrEnum):
    PARSED = "parsed"
    SYNTAX_ERROR = "syntax_error"
    RECURSION_ERROR = "recursion_error"
    SKIPPED_NON_PYTHON = "skipped_non_python"
    TIMEOUT = "timeout"

@dataclass(frozen=True, slots=True)
class SourceLocationMetadata:
    line_count: int
    size_bytes: int
    encoding: str = "utf-8"

@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    relative_path: str
    status: ParseStatus
    message: str  # Sanitized; no host paths or secret content
    line: int | None = None
    offset: int | None = None

@dataclass(frozen=True, slots=True)
class ParsedFile:
    relative_path: str
    language: str  # "python" | "text" | ...
    content: str
    lines: tuple[str, ...]
    ast_tree: ast.Module | None
    parse_status: ParseStatus
    syntax_error: ParseDiagnostic | None
    source_metadata: SourceLocationMetadata
```
- **Design Rationale (`REQ-PARSE-01`, `REQ-SEC-01`)**: Parsing happens **once** per file via `ast.parse(content, filename=relative_path, type_comments=False)`—never executing or importing target code. Pre-splitting `lines` avoids repeated `.splitlines()` allocations across rules.

### 2.2 `BaseRule` Contract (`src/sec_review/rules/base.py`)
```python
@dataclass(frozen=True, slots=True)
class RuleMetadata:
    rule_id: str  # Stable ID, e.g. "SEC-001", "PY-SINK-001"
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    cwe_id: str | None
    supported_languages: frozenset[str]  # e.g. frozenset({"python"}) or frozenset({"*"})
    remediation: str
    tags: frozenset[str] = frozenset()

class BaseRule(Protocol):
    @property
    def metadata(self) -> RuleMetadata: ...

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]: ...
```
- **Invariants**:
  - Rules must be stateless/pure during `evaluate()`.
  - Secret rules **must** redact matched values in `Finding.snippet` (`REQ-SEC-03`, max `2000` chars per `MAX_SNIPPET_LENGTH`).
  - Regex-based rules must avoid nested quantifiers / catastrophic backtracking (`REQ-SEC-04`).

### 2.3 `RuleRegistry` Contract (`src/sec_review/rules/registry.py`)
- **Registration & Duplicate Protection**: `register(rule: BaseRule) -> None` validates `RuleMetadata` (`rule_id` non-empty, `cwe_id` matches `^CWE-\d+$` if set, `supported_languages` non-empty) and raises `DuplicateRuleError` on duplicate `rule_id`.
- **Invalid Rule Handling**: Rules failing interface or metadata validation raise `InvalidRuleError` at registration time without corrupting existing registered rules.
- **Discovery**: `discover_builtin_rules()` explicitly registers built-in deterministic rules. Third-party plugins are **not** auto-discovered (`REQ-SEC-05`).
- **Deterministic Ordering**: `list_rules(enabled=..., disabled=..., min_severity=...)` returns a `tuple[BaseRule, ...]` sorted by `rule.metadata.rule_id` (ascending), guaranteeing reproducible scan output.

### 2.4 `ScanConfig` Contract (`src/sec_review/engine/config.py`)
```python
@dataclass(frozen=True, slots=True)
class ScanConfig:
    target: str | Path
    collection: CollectionConfig = field(default_factory=CollectionConfig)
    enabled_rules: frozenset[str] | None = None
    disabled_rules: frozenset[str] = field(default_factory=frozenset)
    min_severity: Severity = Severity.INFO
    per_file_timeout_seconds: float = 2.0
    total_scan_timeout_seconds: float = 60.0
    max_findings: int = 5_000
    enable_plugins: bool = False        # REQ-SEC-05: opt-in only
    enable_ai_review: bool = False      # REQ-SEC-06: opt-in & separate
```
- `__post_init__` validates `per_file_timeout_seconds > 0`, `total_scan_timeout_seconds > 0`, and `max_findings >= 1`.

---

## 3. Error Isolation & Security Controls

### 3.1 Fault Isolation (`REQ-ENG-01`, `REQ-SEC-04`)
1. **Parser Isolation**: `ast.parse` is wrapped in `try/except (SyntaxError, RecursionError, ValueError)`. Failures produce a `ParsedFile` with `ast_tree=None` and `parse_status` set accordingly; other files continue parsing, and text/secret rules can still inspect `content`.
2. **Rule Isolation**: Each `rule.evaluate(parsed_file)` call runs inside an isolation wrapper catching `Exception` and enforcing `per_file_timeout_seconds` and `total_scan_timeout_seconds`. A failing or timed-out rule records a `ScanDiagnostic(rule_id, relative_path, reason)` and **never** aborts other rules or files.
3. **Finding Cap**: Once `len(findings) >= config.max_findings`, the engine halts additional rule evaluations cleanly and records a truncation diagnostic.

### 3.2 Secret Redaction & Safe Errors (`REQ-SEC-03`, `REQ-SEC-07`)
- Secret rules pass matched tokens through a central `redact_secret(value: str) -> str` utility (e.g., preserving at most a 4-char prefix or masking with `***REDACTED***`) before constructing `Finding.snippet`.
- Diagnostics, logs, and API error payloads use `relative_path` only—never absolute host filesystem paths, stack traces, or raw source lines.

---

## 4. Trust Boundaries & Security Assumptions

| Boundary | Description | Enforcement Mechanism |
| :--- | :--- | :--- |
| **TB-1** | Untrusted Target Repo → `ingestion/` | Phase 1 `collect_files()` (symlinks, junctions, traversal, size/count/total-byte caps, binary/UTF-8). |
| **TB-2** | Untrusted Source → `parsing/` & `rules/` | Static-only `ast.parse` (`REQ-SEC-01`), `RecursionError` capture, ReDoS-safe regexes, timeouts. |
| **TB-3** | Untrusted Callers → `api/` & `cli/` | Payload size limits, auth dependency hook, rate limiting, safe temp-dir cleanup, sanitized HTTP errors. |
| **TB-4** | Core Engine → Third-Party Plugins | Opt-in only (`enable_plugins=False`), isolated loader/interface, exception & timeout containment (`REQ-SEC-05`). |
| **TB-5** | Deterministic Core → Optional AI Review | Strictly separate post-scan or opt-in module (`enable_ai_review=False`), never gates deterministic findings (`REQ-SEC-06`). |

---

## 5. Adapter & Reporting Design

### 5.1 FastAPI Adapter (`src/sec_review/api/`) (`REQ-API-01`, `REQ-SEC-07`)
- `GET /health`: returns `{"status": "ok", "version": __version__}`.
- `POST /scan`: accepts bounded scan request, delegates to `engine.scan(ScanConfig(...))`, returns `ScanReport` JSON.
- **Security Controls**:
  - Request body size limit middleware (reject oversized payloads with `413`).
  - Pluggable authentication dependency (`APIKeyHeader` / bearer hook, configurable for deployment).
  - Rate-limiting middleware/hook (`429 Too Many Requests`).
  - If archive/file upload is supported, extract strictly inside `tempfile.TemporaryDirectory()` with zip-slip/size validation and guaranteed `finally` cleanup.
  - Sanitized error handlers (`400`/`404`/`422`/`500`) without stack traces.
- **Post-Implementation Alignment (`fix/pre-merge-security-findings`, documented on `docs/production-deployment-hardening`):**
  - **Implemented on `fix/pre-merge-security-findings`:** Fail-closed `X-API-Key` auth via `secrets.compare_digest` (`SEC_REVIEW_API_KEY`, explicit `SEC_REVIEW_ALLOW_UNAUTHENTICATED=1` dev opt-out); `RequestSizeLimitMiddleware` enforcing `1 MiB` on `Content-Length` and streamed ASGI bodies (`413`); inline `files` materialization in `tempfile.TemporaryDirectory()` (`1 MiB` aggregate cap) and allowlisted `SEC_REVIEW_ALLOWED_ROOTS` with intermediate symlink/junction checks; separate `scan_limiter` (`60`/min per `client_host`+key hash), `ip_scan_limiter` (`120`/min per `client_host`), and post-auth-failure `auth_limiter` (`20`/min per `client_host`).
  - **Known Deployment Limitations (documented on `docs/production-deployment-hardening`):** `SlidingWindowRateLimiter` is process-local (does not coordinate across multiple workers/instances); `auth_limiter` throttles failed-auth responses rather than preventing every credential-verification attempt; `client_host` requires trusted proxy configuration before forwarded client IPs can be trusted; component checks on `allowed_roots` do not eliminate local filesystem TOCTOU races if directories inside an allowed root are writable by untrusted actors. See `docs/DEPLOYMENT.md`.

### 5.2 CLI Adapter (`src/sec_review/cli/`) (`REQ-CLI-01`)
- Entrypoint `sec-review = "sec_review.cli.main:main"` in `pyproject.toml`.
- Flags: `<target>`, `--format {text,json,sarif}`, `--fail-on {critical,high,medium,low,info}`, `--min-severity`, `--disable-rule`.
- Exit codes: `0` (no findings >= `--fail-on`), `1` (findings >= `--fail-on`), `2` (invalid target/config/runtime error).

### 5.3 Reporting (`src/sec_review/reporting/`) (`REQ-REP-01`)
- **SARIF v2.1.0**: Maps `ScanReport` to `$schema`, `version: "2.1.0"`, `runs[0].tool.driver.rules`, and `runs[0].results` with `physicalLocation.artifactLocation.uri` (POSIX `relative_path`) and `region` (`startLine`, `endLine`).
- **JSON & Text**: Deterministic ordering by `(severity_rank, file_path, start_line, rule_id)`.

---

## 6. Architecture Decisions (ADRs)

| ADR | Decision | Requirement Mapping | Rationale |
| :--- | :--- | :--- | :--- |
| **ADR-001** | Parse Python once into immutable `ParsedFile` | `REQ-PARSE-01`, `REQ-SEC-01` | Eliminates redundant `ast.parse` calls; guarantees zero code execution. |
| **ADR-002** | `Protocol`-based `BaseRule` + explicit `RuleRegistry` | `REQ-RULE-01`, `REQ-RULE-02`, `REQ-ENG-01` | Decouples rules from engine while enforcing deterministic ordering and duplicate checks. |
| **ADR-003** | Opt-in isolated plugin boundary (`enable_plugins=False`) | `REQ-SEC-05` | Prevents untrusted third-party code from mutating core engine or auto-executing. |
| **ADR-004** | Optional, separate AI review (`enable_ai_review=False`) | `REQ-SEC-06` | Keeps deterministic SAST reproducible, offline-capable, and auditable. |
| **ADR-005** | Thin adapters (`api/`, `cli/`) with zero business logic | `REQ-API-01`, `REQ-CLI-01` | Ensures identical scan semantics across CLI, API, and CI/CD. |

---

## 7. Extensibility & Testing Strategy

### Extensibility
- **New Built-in Rules**: Implement `BaseRule`, register in `discover_builtin_rules()`, and add true-positive, false-positive, and false-negative tests.
- **Third-Party Plugins**: Loaded only when `ScanConfig.enable_plugins=True` via explicit entrypoints/allowlist, wrapped in the same fault/timeout isolation boundary.

### Testing Strategy (`REQ-RULE-03`, `REQ-QUAL-02`)
- **Unit Tests**: `ParsedFile` / `SyntaxError` / `RecursionError` tests; per-rule true-positive, **false-positive** (benign code), and **false-negative** (evasion/alias) tests; `RuleRegistry` duplicate/invalid rule tests.
- **Integration Tests**: `engine.scan()` on vulnerable & clean fixture repos; timeout & fault-isolation tests; `FastAPI` `TestClient` tests (auth, rate limit, payload cap, error sanitization); CLI exit-code tests; SARIF schema validation.
- **Regression Gate**: Every phase must pass all existing tests (currently 20 passed, 1 platform-skipped) + new tests + `ruff check src tests`.

---

## 8. Phase 2 Measurable Acceptance Criteria
1. All 7 design deliverables (`ParsedFile`, `BaseRule`, `RuleRegistry`, `ScanConfig`, error isolation, module interfaces, ADRs/testing/extensibility) documented in `.planning/PHASE-2-DESIGN.md`.
2. Every architectural decision is mapped to `REQ-*` requirements and `TB-1`–`TB-5` trust boundaries.
3. No `parsing/`, `rules/`, `engine/`, `api/`, or `cli/` implementation code created prematurely.
4. Existing `pytest` suite (`20 passed, 1 skipped`) and `ruff check src tests` pass unchanged.
