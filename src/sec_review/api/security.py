"""Security controls for the FastAPI adapter.

Controls implemented:
- Constant-time API key authentication via ``secrets.compare_digest`` (from env).
- Streaming request body size enforcement (HTTP 413) while receiving data.
- Bounded process-local sliding-window rate limiter (HTTP 429).
  Note: This limiter is process-local and does not coordinate across multiple
  worker processes or distributed instances.
- Allowlisted server filesystem target resolution with symlink/junction checks.
- Safe ``tempfile.TemporaryDirectory`` materialization for inline files.
"""

from __future__ import annotations

import os
import secrets
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request, status
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sec_review.api.schemas import InlineFile


@dataclass(frozen=True, slots=True)
class ApiSettings:
    """Configuration for API authentication, limits, and filesystem access.

    Authentication fails closed by default (``require_auth=True``). Production
    deployments must set ``SEC_REVIEW_API_KEY``; unauthenticated local access is
    permitted only when ``require_auth=False`` (via ``SEC_REVIEW_ALLOW_UNAUTHENTICATED=1``).
    """

    api_key: str | None = None
    require_auth: bool = True
    allowed_roots: tuple[Path, ...] = ()
    max_request_bytes: int = 1_048_576  # 1 MiB
    max_inline_total_bytes: int = 1_048_576  # 1 MiB
    rate_limit_requests: int = 60
    rate_limit_window_seconds: float = 60.0
    auth_rate_limit_requests: int = 20
    ip_scan_rate_limit_requests: int = 120
    max_rate_limit_clients: int = 1_024

    def __post_init__(self) -> None:
        if self.require_auth and (self.api_key is None or not self.api_key.strip()):
            raise ValueError(
                "API authentication is required by default; set SEC_REVIEW_API_KEY "
                "or explicitly opt out with SEC_REVIEW_ALLOW_UNAUTHENTICATED=1."
            )
        if not self.require_auth and self.api_key is not None:
            raise ValueError(
                "Contradictory ApiSettings: api_key cannot be set when require_auth is False."
            )
        if self.max_request_bytes < 1 or self.max_inline_total_bytes < 1:
            raise ValueError("Payload size limits must be >= 1.")
        if (
            self.rate_limit_requests < 1
            or self.rate_limit_window_seconds <= 0
            or self.auth_rate_limit_requests < 1
            or self.ip_scan_rate_limit_requests < 1
        ):
            raise ValueError("Rate limit parameters must be positive.")
        if self.max_rate_limit_clients < 1:
            raise ValueError("max_rate_limit_clients must be >= 1.")

    @classmethod
    def from_env(cls) -> ApiSettings:
        """Load API settings from environment variables with fail-closed defaults."""
        raw_key = (os.environ.get("SEC_REVIEW_API_KEY") or "").strip() or None
        raw_opt_out = os.environ.get("SEC_REVIEW_ALLOW_UNAUTHENTICATED", "").strip()
        if raw_opt_out not in {"", "0", "1"}:
            raise ValueError(
                "Invalid SEC_REVIEW_ALLOW_UNAUTHENTICATED value; "
                "use '1' for local development or leave unset."
            )
        allow_unauth = raw_opt_out == "1"
        if allow_unauth and raw_key is not None:
            raise ValueError(
                "Contradictory configuration: SEC_REVIEW_API_KEY and "
                "SEC_REVIEW_ALLOW_UNAUTHENTICATED=1 cannot both be set."
            )

        raw_roots = os.environ.get("SEC_REVIEW_ALLOWED_ROOTS", "")
        roots = tuple(
            Path(entry.strip()).resolve()
            for entry in raw_roots.split(os.pathsep)
            if entry.strip()
        )
        return cls(
            api_key=raw_key,
            require_auth=not allow_unauth,
            allowed_roots=roots,
        )


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(callable(is_junction) and is_junction())


class _BodyTooLargeError(Exception):
    """Internal sentinel raised while streaming an oversized request body."""


class RequestSizeLimitMiddleware:
    """ASGI middleware enforcing ``max_request_bytes`` while receiving request body."""

    def __init__(self, app: ASGIApp, max_request_bytes: int) -> None:
        self.app = app
        self.max_request_bytes = max_request_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers") or ())
        raw_len = headers.get(b"content-length")
        if raw_len is not None:
            try:
                content_length = int(raw_len.decode("ascii"))
            except ValueError:
                response = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
                await response(scope, receive, send)
                return
            if content_length > self.max_request_bytes:
                response = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Request payload exceeds maximum allowed size."},
                )
                await response(scope, receive, send)
                return

        received_bytes = 0
        too_large = False
        response_started = False

        async def bounded_receive() -> Message:
            nonlocal received_bytes, too_large
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_request_bytes:
                    too_large = True
                    raise _BodyTooLargeError()
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if too_large:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, guarded_send)
        except _BodyTooLargeError:
            too_large = True

        if too_large and not response_started:
            response = JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={"detail": "Request payload exceeds maximum allowed size."},
            )
            await response(scope, receive, send)


class SlidingWindowRateLimiter:
    """Bounded process-local sliding-window rate limiter per client key."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        max_clients: int = 1_024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.clock = clock
        self._buckets: dict[str, deque[float]] = {}

    def is_limited(self, client_key: str) -> bool:
        """Return True if ``client_key`` has already reached its window limit."""
        now = self.clock()
        cutoff = now - self.window_seconds
        bucket = self._buckets.get(client_key)
        if bucket is None:
            return False
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return len(bucket) >= self.max_requests

    def check(self, client_key: str) -> None:
        """Record a request for ``client_key`` or raise HTTP 429 if limit exceeded."""
        now = self.clock()
        cutoff = now - self.window_seconds

        if client_key not in self._buckets:
            if len(self._buckets) >= self.max_clients:
                oldest_key = next(iter(self._buckets))
                del self._buckets[oldest_key]
            self._buckets[client_key] = deque()

        bucket = self._buckets[client_key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Retry later.",
            )
        bucket.append(now)


def verify_api_key(request: Request, settings: ApiSettings) -> None:
    """Enforce constant-time X-API-Key verification when authentication is enabled."""
    if not settings.require_auth and settings.api_key is None:
        return

    if settings.api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API authentication is required but not configured.",
        )

    provided = request.headers.get("X-API-Key")
    if not provided:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key.",
        )
    if not secrets.compare_digest(provided, settings.api_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key.",
        )


def resolve_allowed_target(raw_target: str, settings: ApiSettings) -> Path:
    """Validate and resolve a server target strictly within ``settings.allowed_roots``.

    Checks the final candidate and every intermediate path component beneath the
    matching allowed root for symlinks/junctions. Note: component validation does
    not eliminate local filesystem TOCTOU races if an attacker can modify
    directories inside ``allowed_roots``.
    """
    if not settings.allowed_roots:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Server filesystem scanning is disabled; submit inline files.",
        )

    candidate = Path(raw_target)
    if _is_reparse_or_symlink(candidate):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Symlink and junction targets are not permitted.",
        )

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan target was not found.",
        ) from exc

    matched_pair: tuple[Path, Path] | None = None
    for raw_root in settings.allowed_roots:
        resolved_root = raw_root.resolve()
        if resolved.is_relative_to(resolved_root):
            matched_pair = (raw_root.absolute(), resolved_root)
            break

    if matched_pair is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scan target is outside configured allowed roots.",
        )

    abs_candidate = candidate.absolute()
    raw_root_abs, resolved_root = matched_pair
    if abs_candidate.is_relative_to(raw_root_abs):
        base, rel_parts = raw_root_abs, abs_candidate.relative_to(raw_root_abs).parts
    elif abs_candidate.is_relative_to(resolved_root):
        base, rel_parts = resolved_root, abs_candidate.relative_to(resolved_root).parts
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Symlink and junction targets are not permitted.",
        )

    curr = base
    for part in rel_parts:
        if part in {".", ".."}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Path traversal segments are not permitted.",
            )
        curr = curr / part
        if _is_reparse_or_symlink(curr):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Symlink and junction targets are not permitted.",
            )
    return resolved


@contextmanager
def materialize_inline_files(
    files: list[InlineFile],
    max_total_bytes: int,
) -> Iterator[Path]:
    """Safely write inline files into an isolated temporary directory with guaranteed cleanup."""
    total_bytes = 0
    encoded_entries: list[tuple[str, bytes]] = []
    for item in files:
        raw = item.content.encode("utf-8")
        total_bytes += len(raw)
        if total_bytes > max_total_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Aggregate inline file content exceeds maximum allowed size.",
            )
        encoded_entries.append((item.relative_path, raw))

    with tempfile.TemporaryDirectory(prefix="sec_review_") as tmp_dir:
        tmp_root = Path(tmp_dir).resolve()
        for rel_posix, raw in encoded_entries:
            dest = tmp_root / rel_posix
            dest.parent.mkdir(parents=True, exist_ok=True)
            if _is_reparse_or_symlink(dest.parent) or _is_reparse_or_symlink(dest):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid inline file path.",
                )
            if not dest.resolve(strict=False).is_relative_to(tmp_root):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Inline file path escapes temporary root.",
                )
            dest.write_bytes(raw)
        yield tmp_root
