# Sentinel AI (`sec-review`) — Production Deployment Hardening Guide

This document defines the security architecture, operational controls, and known limitations for deploying Sentinel AI's FastAPI service (`sec_review.api:create_app`) outside local development.

> [!IMPORTANT]
> **CI green != production-ready.** Passing GitHub Actions CI, SAST, and SBOM checks verifies code and packaging integrity—not the security of your runtime environment, reverse proxy, TLS posture, or secret management.

---

## 1. Deployment Architecture and Trust Boundaries

Sentinel AI's HTTP API is a **thin adapter** over `sec_review.engine.scan()`. A hardened deployment places an external TLS-terminating reverse proxy / API gateway in front of one or more isolated application workers:

```text
[ Untrusted Clients ]
         │  HTTPS (TLS 1.2+ / 1.3)
         ▼
[ Reverse Proxy / API Gateway ]  <-- External rate limiting, WAF, header stripping,
         │                           TLS termination, body-size cap
         │  HTTP on private loopback / internal network
         ▼
[ Uvicorn / FastAPI (sec_review.api) ]  <-- X-API-Key auth, RequestSizeLimitMiddleware,
         │                                  process-local SlidingWindowRateLimiter
         ▼
[ Core Engine (sec_review.engine) ]     <-- Static AST parsing only (zero code execution),
         │                                  secret redaction, cooperative timeouts
         ▼
[ Ephemeral TempDir / Allowlisted Roots ]
```

Trust boundaries:
- **Edge → Reverse Proxy:** Untrusted internet/network traffic, untrusted `X-Forwarded-For` headers, arbitrary request bodies.
- **Reverse Proxy → FastAPI:** Authenticated or edge-throttled requests over a private network or loopback interface.
- **FastAPI → Core Engine:** Validated `ScanRequest` payloads materialized in `tempfile.TemporaryDirectory()` (for inline files) or resolved against `SEC_REVIEW_ALLOWED_ROOTS`.
- **Core Engine → Scanned Code:** Scanned source code is **never executed** or imported (`ast.parse` only).

---

## 2. API Authentication and Secret Management

- **Fail-closed default (`ApiSettings.from_env()`):**
  - `require_auth` defaults to `True`.
  - If `SEC_REVIEW_API_KEY` is missing or whitespace-only while `require_auth=True`, application startup fails with `ValueError`.
  - Verification uses `secrets.compare_digest()` against the `X-API-Key` HTTP header (`401` when missing, `403` when invalid).
- **Local-dev opt-out (`SEC_REVIEW_ALLOW_UNAUTHENTICATED`):**
  - Accepted values are unset/`""`, `"0"`, or `"1"`; any other value raises `ValueError`.
  - `"1"` disables API-key enforcement **only** when `SEC_REVIEW_API_KEY` is unset (setting both raises `ValueError`).
  - **Never** enable `SEC_REVIEW_ALLOW_UNAUTHENTICATED=1` in staging, production, or any network-reachable deployment.
- **Secret management practices:**
  - Generate high-entropy API keys (at least 32 random bytes, e.g., `python -c "import secrets; print(secrets.token_urlsafe(32))"`).
  - Inject `SEC_REVIEW_API_KEY` via your platform secret manager (e.g., KMS/Vault/cloud secret store), never in `.env` files committed to Git, Dockerfiles, or command-line arguments.
  - Rotate keys periodically; note that the current implementation supports a single active `SEC_REVIEW_API_KEY` per process, so zero-downtime rotation requires overlapping instances behind your gateway or authenticating at the gateway layer.

---

## 3. TLS Termination and Secure Transport

Uvicorn should **not** be exposed directly to untrusted networks without TLS:
- Terminate **TLS 1.2+ (prefer TLS 1.3)** at a reverse proxy, load balancer, or API gateway.
- Bind Uvicorn to loopback (`127.0.0.1`) or an isolated private container network—never `0.0.0.0` on a public interface. Binding to a private network is insufficient by itself: enforce host firewall rules or network policies restricting the application port strictly to trusted reverse-proxy/API-gateway sources.
- Enforce HTTPS-only access (redirect or reject plaintext HTTP at the edge) because `X-API-Key` is transmitted in request headers.

---

## 4. Reverse Proxy and API Gateway Configuration Requirements

Configure your reverse proxy / API gateway (e.g., Nginx, Envoy, Caddy, or cloud API gateway) with:
- **Body size cap** aligned with or stricter than Sentinel AI's `1 MiB` (`1_048_576` bytes) limit (e.g., `client_max_body_size 1m;` in Nginx).
- **Request timeouts** slightly above `ScanRequest.total_scan_timeout_seconds` (max `120.0` s) so legitimate scans are not prematurely severed, while slowloris/idle connections are closed promptly.
- **Header sanitization:** Strip client-supplied `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` headers at the edge before setting trusted values.
- **Health endpoint exposure:** `GET /health` returns minimal `{"status": "ok", "version": "..."}` without secrets or environment state; restrict `/docs`, `/openapi.json`, or `/scan` access policies at the proxy as required by your organization.

---

## 5. External Rate Limiting and Brute-Force Protection

Deploy **external rate limiting** at the reverse proxy, WAF, or API gateway:
- **Why external limiting is mandatory:**
  - Sentinel AI's `auth_rate_limit_requests` (`20` failed-auth responses per `60.0` s window per `client_host`) is applied **after** `verify_api_key()` fails so an unauthenticated flood on a shared IP cannot lock out valid authenticated users.
  - Because `verify_api_key()` executes before `auth_limiter.check()`, application-level throttling limits `401`/`403` *responses* rather than preventing every credential-verification attempt.
- **Recommended gateway controls:**
  - Enforce edge IP/CIDR rate limits and burst caps on `POST /scan`.
  - Add WAF/gateway alerting and temporary IP blocks on sustained `401`/`403`/`429` spikes.

---

## 6. Process-Local Rate-Limiter Limitations

`SlidingWindowRateLimiter` (`src/sec_review/api/security.py`) stores sliding-window timestamps in an in-memory Python `dict` (`_buckets`) bounded by `max_rate_limit_clients` (`1_024` FIFO-evicted keys):
- **Not shared across processes or hosts:** Quotas are strictly per-process.
- **Eviction under high cardinality:** If more than `1_024` distinct client keys appear concurrently, the oldest bucket is evicted, resetting that key's local window.
- **No persistence:** Restarting a worker clears all rate-limit state.
- **No env-var tuning:** `ApiSettings.from_env()` currently uses the class defaults (`rate_limit_requests=60`, `ip_scan_rate_limit_requests=120`, `auth_rate_limit_requests=20`, `rate_limit_window_seconds=60.0`, `max_rate_limit_clients=1_024`). Adjusting them requires programmatic `ApiSettings(...)` construction or external gateway enforcement.

---

## 7. Multi-Worker and Multi-Instance Deployment Considerations

If you run multiple Uvicorn workers (`--workers N`) or multiple container replicas:
- **Effective per-instance multiplier:** Each worker maintains its own `SlidingWindowRateLimiter`. With `N` workers and default `auth_rate_limit_requests=20`, an attacker could receive up to `20 * N` failed-auth responses per window across workers before every worker throttles them.
- **Recommendation:** Rely on centralized external rate limiting (reverse proxy, API gateway, or Redis-backed edge limiter) as the primary enforcement layer whenever `N > 1` or multiple replicas are deployed.

---

## 8. Trusted Proxy and Client IP Handling

Sentinel AI derives `client_host` from `request.client.host` (defaulting to `"unknown"`). It intentionally **does not** read `X-Forwarded-For` directly, preventing trivial header spoofing.
- **Behind a reverse proxy:** Without proxy-header handling, `request.client.host` is the proxy's IP, meaning all clients appear to share one IP for `ip_scan_rate_limit_requests` (`120`/min) and `auth_rate_limit_requests` (`20`/min).
- **Safe configuration:** Only enable Uvicorn `--proxy-headers` with an explicit, narrow `--forwarded-allow-ips` allowlist matching your trusted proxy's internal IP/CIDR—and ensure that proxy strips any untrusted client `X-Forwarded-For` headers. Never set `--forwarded-allow-ips "*"` on a network-reachable service.

---

## 9. Filesystem Allowlist and Container Isolation

- **Prefer inline file submission:** Keep `SEC_REVIEW_ALLOWED_ROOTS` unset in remote/multi-tenant deployments. When unset, `POST /scan` with `target` is disabled (`HTTP 403`) and only inline `files` (materialized into an ephemeral `tempfile.TemporaryDirectory`) are accepted.
- **When `SEC_REVIEW_ALLOWED_ROOTS` is used:**
  - Paths are separated by `os.pathsep` (`;` on Windows, `:` on POSIX) and resolved at startup.
  - `resolve_allowed_target()` rejects symlinks, Windows junctions, and `..`/`.` traversal segments across all intermediate components beneath the matched root.
  - **TOCTOU limitation:** Component validation cannot eliminate local filesystem Time-of-Check to Time-of-Use (TOCTOU) races if an untrusted process can modify directories inside `allowed_roots` concurrently with a scan. Mount allowed scan roots **read-only** (`:ro`) in containers.
- **Container hardening:**
  - Run as a non-root user with dropped Linux capabilities (`--cap-drop=ALL`).
  - Use a read-only root filesystem (`--read-only`) with a bounded, `noexec,nosuid,nodev` temporary mount for `TMPDIR` (used by `tempfile.TemporaryDirectory`).
  - Isolate egress network access if the API does not need outbound connectivity.

---

## 10. Request-Size and Resource Limits

Enforced application limits:
- `RequestSizeLimitMiddleware`: `1_048_576` bytes (`1 MiB`) default on both `Content-Length` and chunked/streamed ASGI bodies (`HTTP 413`).
- `max_inline_total_bytes`: `1_048_576` bytes (`1 MiB`) aggregate UTF-8 byte cap across `files` (`HTTP 413`).
- `ScanRequest`:
  - `files`: max `100` files; `InlineFile.content` max `512 * 1024` chars; `InlineFile.relative_path` max `256` chars.
  - `max_findings`: default `500`, max `5_000`.
  - `per_file_timeout_seconds`: default `2.0` s, max `30.0` s.
  - `total_scan_timeout_seconds`: default `30.0` s, max `120.0` s.
- **Resource-exhaustion protections:** Set container memory/CPU limits and proxy request timeouts because Sentinel AI's engine timeouts are **cooperative** (checked between rules/files; a single long-running operation is not preemptively killed mid-call).

---

## 11. Logging, Monitoring, and Incident Response

- Sentinel AI sanitizes HTTP error responses and scan diagnostics (no raw secrets, stack traces, or host filesystem paths in API error payloads).
- **Recommended telemetry & alerts:**
  - Log structured access logs at the reverse proxy and Uvicorn (`--no-access-log` is optional if proxy logs are authoritative; never log `X-API-Key` headers).
  - Alert on spikes in `401`/`403` (credential guessing), `413` (oversized payload probes), `429` (rate-limit saturation), and `500` responses.
  - Monitor `TMPDIR` disk usage and worker memory/CPU saturation.

---

## 12. Dependency Updates and Vulnerability Management

- Runtime dependencies (`pyproject.toml`): `pydantic>=2.7,<3.0`, `fastapi>=0.111,<1.0`, `uvicorn>=0.30,<1.0` on Python `>=3.11`.
- Dependabot (`.github/dependabot.yml`) tracks `pip` and `github-actions` updates; `.github/workflows/security.yml` runs `pip-audit` against runtime dependencies and generates a CycloneDX SBOM (`sentinel-ai-runtime-sbom.cdx.json`).
- **Operator responsibility:** Pin and lock production image/environment dependencies, rebuild images promptly when CVEs affect Python, FastAPI, Starlette, Pydantic, or Uvicorn, and verify SBOMs prior to release.

---

## 13. Production Deployment Checklist

- [ ] `SEC_REVIEW_API_KEY` is generated with high entropy and injected from a secret manager.
- [ ] `SEC_REVIEW_ALLOW_UNAUTHENTICATED` is **unset** (never `"1"` in production).
- [ ] `SEC_REVIEW_ALLOWED_ROOTS` is unset (inline-only) or strictly scoped to read-only mounts.
- [ ] TLS 1.2+/1.3 is terminated at a reverse proxy/API gateway; Uvicorn binds only to loopback or a private network.
- [ ] Reverse proxy enforces body size limits (`<= 1 MiB`), timeouts, and external rate limiting.
- [ ] Reverse proxy strips untrusted `X-Forwarded-For` headers; if `--proxy-headers` is enabled on Uvicorn, `--forwarded-allow-ips` is restricted to the proxy's exact IP/CIDR.
- [ ] Container runs as non-root with read-only rootfs, bounded `noexec` `/tmp`, and CPU/memory limits.
- [ ] Monitoring/alerting is active for `401`, `403`, `413`, `429`, and `500` rates.

---

## 14. Known Limitations and Residual Risks

1. **Process-local rate limiting:** `SlidingWindowRateLimiter` does not synchronize across workers or replicas and evicts oldest keys past `1_024` entries.
2. **Auth-failure response throttling:** `verify_api_key()` runs before `auth_limiter.check()`, so shared-IP valid users are protected from lockout, but `auth_limiter` throttles failed responses rather than blocking credential verification before `compare_digest`.
3. **Cooperative scan timeouts:** Engine timeouts are checked between files/rules rather than preempting a single stuck rule or parser call.
4. **Local filesystem TOCTOU:** `resolve_allowed_target()` cannot prevent races if an attacker has write access to directories inside `SEC_REVIEW_ALLOWED_ROOTS`.
5. **Single static API key:** `ApiSettings.from_env()` supports one `SEC_REVIEW_API_KEY` value without built-in multi-tenant key scoping or zero-downtime dual-key rotation.
6. **Non-env-configurable numeric limits:** `ApiSettings.from_env()` does not currently expose environment variables for `max_request_bytes`, `max_inline_total_bytes`, or rate-limit counts/windows.
