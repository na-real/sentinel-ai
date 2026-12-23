# Phase 6: FastAPI Adapter — Implementation Plan

- **Branch:** `feat/phase-6-fastapi-adapter` (branched from `feat/phase-5-core-engine` `ecc2ca8`)
- **Status:** Plan drafted — **awaiting review and approval before implementation**.
- **Dependencies:** Phase 5 (`src/sec_review/engine/`).
- **Requirements Covered:** `REQ-SEC-03`, `REQ-SEC-04`, `REQ-SEC-07`, `REQ-API-01`, `REQ-QUAL-01`, `REQ-QUAL-02`.

---

## 1. Planned Modules (`src/sec_review/api/`)
1. **`src/sec_review/api/schemas.py`**:
   - `HealthResponse` (`status: Literal["ok"]`, `version: str`).
   - `ScanRequest` (Pydantic `BaseModel` with `target: str | None = None`, `files: list[InlineFile] | None = None` bounded by max file count and payload size, `min_severity`, `enabled_rules`, `disabled_rules`, `max_findings`, `per_file_timeout_seconds`, `total_scan_timeout_seconds`).
   - `ScanApiResponse` (`report: ScanReport`, `diagnostics: tuple[ScanDiagnosticPayload, ...]`, `truncated: bool`).
2. **`src/sec_review/api/security.py`**:
   - **Request Size Limit Middleware**: rejects requests whose `Content-Length` or body exceeds `max_request_bytes` (e.g., `1 MiB` default) with HTTP `413 Content Too Large`.
   - **Optional Auth Dependency**: configurable API-key bearer/header guard (`X-API-Key` using `secrets.compare_digest`), disabled only if explicitly configured for local dev, or enforced when `api_key` is configured.
   - **In-Memory Sliding-Window Rate Limiter**: configurable per-client rate limit returning HTTP `429 Too Many Requests`.
   - **Safe Target & Temp-File Handling**:
     - If `target` path is provided, validate against an optional `allowed_roots` allowlist (rejecting unauthorized host paths with `403`/`400` and never echoing host paths in error messages).
     - If inline files are submitted, materialize them strictly inside `tempfile.TemporaryDirectory()` with relative-path sanitization (no `..`, no absolute paths, no symlinks) and guaranteed cleanup in a `finally`/context-manager block.
3. **`src/sec_review/api/app.py`**:
   - `create_app(settings: ApiSettings | None = None) -> FastAPI`:
     - `GET /health` -> `HealthResponse`.
     - `POST /scan` -> delegates strictly to `engine.scan(ScanConfig(...))` (thin adapter; zero duplicated parsing/rule logic).
     - Sanitized exception handlers (`400`, `403`, `404`, `413`, `422`, `429`, `500`) never leaking stack traces, host paths, or cleartext secrets.
4. **`src/sec_review/api/__init__.py`**: Clean exports (`create_app`, `ApiSettings`).

## 2. Planned Tests (`tests/test_api.py`)
- `GET /health` returns `200` with `status == "ok"` and version.
- `POST /scan` on valid target directory and inline files returns `ScanReport` with redacted secrets.
- Path allowlist / missing target returns `403` / `404` with sanitized error message (no host path leakage).
- Oversized request body returns `413`.
- Rate limiting returns `429` when exceeded.
- API key authentication returns `401`/`403` when missing/invalid and `200` when valid.
- Temporary directory cleanup verified after inline-file scan (even on error).

## 4. Implementation Evidence (`feat/phase-6-fastapi-adapter`)
- Implemented `src/sec_review/api/schemas.py`, `security.py`, `app.py`, and `__init__.py`.
- `GET /health` returns minimal `{"status": "ok", "version": ...}` without exposing env vars.
- `POST /scan` delegates strictly to `engine.scan()`, sanitizing `ScanReport.target` and error responses.
- Enforced fail-closed authentication (`require_auth=True` by default, `SEC_REVIEW_API_KEY` required unless `SEC_REVIEW_ALLOW_UNAUTHENTICATED=1`, contradictory configs rejected) via `secrets.compare_digest()`, `RequestSizeLimitMiddleware` (`413`), bounded process-local `SlidingWindowRateLimiter` (`429`), allowlisted `allowed_roots` (`403`/`404`), and `tempfile.TemporaryDirectory` cleanup.
- Added 10 integration/security tests in `tests/test_api.py` (including fail-closed auth startup checks and genuine multi-chunk streamed ASGI body tests without `Content-Length`).

## 5. Post-Implementation Alignment & Deployment Limitations
- **Implemented refinements (implemented on `fix/pre-merge-security-findings`):**
  - `resolve_allowed_target()` checks every intermediate path component beneath the matched `allowed_roots` entry for symlinks, Windows junctions, and `.`/`..` traversal segments.
  - `create_app()` separates per-identity scan quotas (`scan_limiter`, `60`/60s), IP-level scan ceiling (`ip_scan_limiter`, `120`/60s), and failed-authentication response throttling (`auth_limiter`, `20`/60s) applied on `verify_api_key()` failure so shared-IP unauthenticated floods do not lock out valid authenticated users.
- **Known deployment limitations (documented on `docs/production-deployment-hardening` in `docs/DEPLOYMENT.md`):**
  - `SlidingWindowRateLimiter` is process-local (`max_rate_limit_clients=1_024`) and does not coordinate across multiple workers or replicas; external reverse-proxy/gateway rate limiting is required for multi-worker or public deployments.
  - `auth_limiter` throttles failed-auth responses after `verify_api_key()` rather than preventing every credential-verification attempt.
  - `client_host` does not trust `X-Forwarded-For` directly; trusted proxy configuration is required before forwarded client IP information can be trusted.
  - `resolve_allowed_target()` component checks do not eliminate local filesystem TOCTOU races if an untrusted actor can modify directories inside `allowed_roots`.
  - `ApiSettings.from_env()` reads only `SEC_REVIEW_API_KEY`, `SEC_REVIEW_ALLOW_UNAUTHENTICATED`, and `SEC_REVIEW_ALLOWED_ROOTS`; byte caps and rate-limit counts use `ApiSettings` defaults unless passed programmatically.
