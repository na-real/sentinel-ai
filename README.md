# Sentinel AI (`sec-review`)

A modular AI Security & Code Review Platform built with a **Core Engine + Thin Adapters** architecture.

> [!WARNING]
> **Production Deployment Notice:** Sentinel AI's built-in FastAPI adapter includes fail-closed API-key authentication, streaming request-size caps, and process-local rate limiting, but it is **not** a standalone internet-facing gateway. Passing CI checks does not make a deployment production-ready. Before exposing the HTTP API beyond localhost, review [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and deploy behind TLS termination, a trusted reverse proxy/API gateway with external rate limiting, and isolated runtime permissions.

## Project Structure

- `src/sec_review/schemas/` — Canonical Pydantic data contracts (`Finding`, `ScanReport`)
- `src/sec_review/ingestion/` — Safe file discovery and untrusted-code boundary guards
- `src/sec_review/parsing/` — AST parsing layer (parse once, analyze with many rules)
- `src/sec_review/rules/` — Deterministic security detectors (secrets & Python sinks)
- `src/sec_review/engine/` — Orchestration pipeline (`ingest -> parse -> rules -> report`)
- `src/sec_review/api/` — FastAPI thin adapter (fail-closed auth, rate limiting, size caps)
- `src/sec_review/cli/` — CLI thin adapter (`sec-review`)
- `src/sec_review/reporting/` — Text, versioned JSON (`1.0.0`), and SARIF 2.1.0 formatters
- `docs/DEPLOYMENT.md` — Production deployment hardening guide and known limitations
- `tests/` — Automated unit & integration tests

## Installation & Local Development

Requires **Python 3.11+**.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

For runtime-only installation (without test/lint tools):

```powershell
pip install .
```

Run tests and linting locally:

```powershell
pytest -v
ruff check src tests
```

Run the CLI:

```powershell
sec-review --help
sec-review scan path/to/repo --format text
sec-review scan path/to/repo --format sarif --fail-on high
```

## Running the HTTP API

The FastAPI adapter (`sec_review.api:create_app`) **fails closed by default**: startup raises a `ValueError` unless `SEC_REVIEW_API_KEY` is set or unauthenticated local mode is explicitly enabled.

### Authenticated Startup (Required for Non-Local Use)

Set `SEC_REVIEW_API_KEY` in the environment (never commit secrets or pass them on the CLI if avoidable) and send it via the `X-API-Key` request header:

```powershell
$env:SEC_REVIEW_API_KEY = "<your-generated-high-entropy-api-key>"
uvicorn sec_review.api:create_app --factory --host 127.0.0.1 --port 8000
```

### Explicit Local-Development Unauthenticated Mode

For isolated local development only, you may opt out of authentication by setting `SEC_REVIEW_ALLOW_UNAUTHENTICATED=1` (leave `SEC_REVIEW_API_KEY` unset; setting both is rejected as contradictory):

```powershell
$env:SEC_REVIEW_ALLOW_UNAUTHENTICATED = "1"
uvicorn sec_review.api:create_app --factory --host 127.0.0.1 --port 8000
```

Never set `SEC_REVIEW_ALLOW_UNAUTHENTICATED=1` on shared, staging, or internet-accessible deployments.

### Filesystem Allowlist (`SEC_REVIEW_ALLOWED_ROOTS`)

Server-side directory scanning (`{"target": "..."}` in `POST /scan`) is **disabled by default** (`HTTP 403`). Remote callers should submit `{"files": [...]}` inline instead.

To allow scanning specific server directories, set `SEC_REVIEW_ALLOWED_ROOTS` using the platform path separator (`;` on Windows, `:` on Linux/macOS):

```powershell
$env:SEC_REVIEW_ALLOWED_ROOTS = "C:\srv\scan-workspaces;C:\srv\readonly-repos"
```

Every `target` is resolved and checked against `allowed_roots`, and symlinks, Windows junctions, and `..` traversal segments are rejected.

### Request-Size, Rate-Limit, and Scan Limits

- **HTTP body & inline caps (`ApiSettings` / `ScanRequest`):**
  - `max_request_bytes`: `1_048_576` bytes (`1 MiB`) default, enforced on both `Content-Length` and chunked/streamed ASGI bodies (`HTTP 413`).
  - `max_inline_total_bytes`: `1_048_576` bytes (`1 MiB`) aggregate UTF-8 byte cap across inline `files` (`HTTP 413`).
  - `ScanRequest.files`: up to `100` files; each `InlineFile.content` up to `512 * 1024` characters and `relative_path` up to `256` characters.
- **Process-local rate limits (`SlidingWindowRateLimiter`, `60.0` s window, `1_024` tracked client keys max):**
  - `rate_limit_requests`: `60` scans/window per authenticated key (`key:{client_host}:{key_hash}`) or anonymous client (`anon:{client_host}`).
  - `ip_scan_rate_limit_requests`: `120` scans/window per `client_host` IP ceiling.
  - `auth_rate_limit_requests`: `20` failed-authentication responses/window per `client_host` (`HTTP 429`).
- **Engine scan limits (`ScanRequest`):**
  - `max_findings`: default `500` (allowed `1`–`5_000`).
  - `per_file_timeout_seconds`: default `2.0` s (allowed `> 0` and `<= 30.0` s).
  - `total_scan_timeout_seconds`: default `30.0` s (allowed `> 0` and `<= 120.0` s).

> [!NOTE]
> Currently, `ApiSettings.from_env()` reads `SEC_REVIEW_API_KEY`, `SEC_REVIEW_ALLOW_UNAUTHENTICATED`, and `SEC_REVIEW_ALLOWED_ROOTS`; byte caps and rate-limit thresholds use `ApiSettings` defaults unless passed programmatically to `create_app(ApiSettings(...))`.

### Key Security Limitations

- **Process-local rate limiting:** In-memory buckets do not coordinate across multiple Uvicorn workers or horizontally scaled instances.
- **Auth-failure response throttling:** Authentication is verified before recording failed-auth throttling so shared-IP attackers cannot lock out valid users; this throttles `401`/`403` responses with `429` rather than eliminating all credential-verification attempts.
- **Proxy headers:** `client_host` comes from `request.client.host`. Do not enable proxy-header forwarding unless a trusted reverse proxy strips and rewrites `X-Forwarded-For` from untrusted clients.
- **Cooperative scan timeouts & local TOCTOU:** Engine timeouts are cooperative between rules/files (they do not preempt a single blocked call), and path validation on `allowed_roots` cannot prevent local filesystem TOCTOU races if an untrusted actor can modify directories inside an allowed root.

See **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** for full production hardening guidance.

## DevSecOps CI/CD & Supply Chain

- **CI (`.github/workflows/ci.yml`):** Runs Ruff, `pytest`, wheel/sdist build, and isolated CLI SARIF smoke tests across Python `3.11`–`3.13` (Ubuntu) and `3.13` (Windows).
- **Security & Supply Chain (`.github/workflows/security.yml`):**
  - Runs Gitleaks secret scanning, Bandit SAST, `pip-audit` on runtime dependencies, CycloneDX runtime SBOM generation (`sentinel-ai-runtime-sbom.cdx.json`), and Sentinel AI self-scanning (`--format sarif --fail-on high`).
  - **Exit-code handling:** Codes `2` and `3` fail immediately as execution errors; code `1` preserves and validates `sentinel-self.sarif` for artifact/Code Scanning visibility while enforcing the security gate.
  - **Fork PR isolation:** Uses `pull_request` (never `pull_request_target`) with read-only permissions and zero secret/SARIF-upload access on PRs.
  - **Immutable pinning:** All GitHub Actions are pinned to verified 40-character commit SHAs and maintained via `.github/dependabot.yml`.
