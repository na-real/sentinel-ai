"""Thin, hardened FastAPI adapter over the Sentinel AI core scanning engine."""

from __future__ import annotations

import hashlib

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from starlette.responses import JSONResponse

from sec_review import __version__
from sec_review.api.schemas import (
    HealthResponse,
    ScanApiResponse,
    ScanDiagnosticPayload,
    ScanRequest,
)
from sec_review.api.security import (
    ApiSettings,
    RequestSizeLimitMiddleware,
    SlidingWindowRateLimiter,
    materialize_inline_files,
    resolve_allowed_target,
    verify_api_key,
)
from sec_review.engine import ScanConfig, scan


def create_app(settings: ApiSettings | None = None) -> FastAPI:
    """Create a configured FastAPI application wrapping ``engine.scan``."""
    cfg = settings or ApiSettings.from_env()
    scan_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
        max_clients=cfg.max_rate_limit_clients,
    )
    ip_scan_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.ip_scan_rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
        max_clients=cfg.max_rate_limit_clients,
    )
    auth_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.auth_rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
        max_clients=cfg.max_rate_limit_clients,
    )

    app = FastAPI(
        title="Sentinel AI",
        version=__version__,
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_request_bytes=cfg.max_request_bytes,
    )

    @app.exception_handler(RequestValidationError)
    async def _validation_error_handler(
        _request: Request,
        _exc: RequestValidationError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": "Invalid scan request payload."},
        )

    @app.exception_handler(Exception)
    async def _unhandled_error_handler(
        _request: Request,
        _exc: Exception,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal scan error."},
        )

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(status="ok", version=__version__)

    @app.post("/scan", response_model=ScanApiResponse)
    async def run_scan(request: Request, payload: ScanRequest) -> ScanApiResponse:
        """Execute a scan after verifying authentication and applying rate limits.

        Authentication is verified before failed-authentication response throttling
        so unauthenticated failures on a shared IP do not lock out valid users.
        Consequently, this throttles failed-auth responses rather than preventing
        every credential-verification attempt.
        """
        client_host = request.client.host if request.client else "unknown"
        if cfg.require_auth or cfg.api_key is not None:
            try:
                verify_api_key(request, cfg)
            except HTTPException:
                auth_limiter.check(client_host)
                raise

            provided_key = request.headers.get("X-API-Key", "")
            key_hash = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()[:16]
            scan_limiter.check(f"key:{client_host}:{key_hash}")
            ip_scan_limiter.check(f"ip:{client_host}")
        else:
            scan_limiter.check(f"anon:{client_host}")

        enabled = frozenset(payload.enabled_rules) if payload.enabled_rules is not None else None
        disabled = frozenset(payload.disabled_rules)

        if payload.files is not None:
            with materialize_inline_files(payload.files, cfg.max_inline_total_bytes) as tmp_root:
                outcome = scan(
                    ScanConfig(
                        target=tmp_root,
                        min_severity=payload.min_severity,
                        enabled_rules=enabled,
                        disabled_rules=disabled,
                        max_findings=payload.max_findings,
                        per_file_timeout_seconds=payload.per_file_timeout_seconds,
                        total_scan_timeout_seconds=payload.total_scan_timeout_seconds,
                    )
                )
            sanitized_report = outcome.report.model_copy(update={"target": "inline"})
        else:
            assert payload.target is not None
            resolved_target = resolve_allowed_target(payload.target, cfg)
            outcome = scan(
                ScanConfig(
                    target=resolved_target,
                    min_severity=payload.min_severity,
                    enabled_rules=enabled,
                    disabled_rules=disabled,
                    max_findings=payload.max_findings,
                    per_file_timeout_seconds=payload.per_file_timeout_seconds,
                    total_scan_timeout_seconds=payload.total_scan_timeout_seconds,
                )
            )
            sanitized_report = outcome.report.model_copy(
                update={"target": resolved_target.name or "target"}
            )

        return ScanApiResponse(
            report=sanitized_report,
            diagnostics=[
                ScanDiagnosticPayload(
                    stage=d.stage,
                    relative_path=d.relative_path,
                    rule_id=d.rule_id,
                    message=d.message,
                )
                for d in outcome.diagnostics
            ],
            truncated=outcome.truncated,
        )

    return app
