"""Independent reporting-layer sanitization for secrets and host paths."""

from __future__ import annotations

import re

from sec_review.rules.base import REDACTION_MARKER, redact_secret

_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Windows drive-letter paths with either backslash or forward slash
    re.compile(r"[A-Za-z]:[\\/][^\s'\",;)}\]]+"),
    # Windows UNC paths (e.g. \\server\share\...)
    re.compile(r"\\\\[A-Za-z0-9_.-]+\\[^\s'\",;)}\]]+"),
    # Common POSIX absolute host prefixes
    re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home|var|etc|tmp|opt|srv|root)/[^\s'\",;)}\]]+"),
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<![A-Za-z0-9_])("
        r"sk-[A-Za-z0-9_-]{16,128}"
        r"|AKIA[0-9A-Z]{16}"
        r"|AIza[0-9A-Za-z_-]{20,64}"
        r"|gh[pousr]_[A-Za-z0-9]{20,128}"
        r"|github_pat_[A-Za-z0-9_]{20,128}"
        r"|xox[baprs]-[A-Za-z0-9-]{10,128}"
        r")(?![A-Za-z0-9_])"
    ),
    re.compile(r"\bBearer\s+([A-Za-z0-9._-]{16,256})\b"),
    re.compile(
        r"(?i)\b(?:password|passwd|pwd|api_key|apikey|secret|token)\b"
        r"\s*[:=]\s*['\"]([^'\"\r\n]{8,128})['\"]"
    ),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
)


def sanitize_text(text: str) -> str:
    """Redact cleartext secrets and absolute host paths without mutating inputs."""
    if not text:
        return ""

    cleaned = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 1:
            cleaned = pattern.sub(
                lambda m: m.group(0).replace(m.group(1), redact_secret(m.group(1))),
                cleaned,
            )
        else:
            cleaned = pattern.sub(f"{REDACTION_MARKER}", cleaned)

    for path_pattern in _HOST_PATH_PATTERNS:
        cleaned = path_pattern.sub("<HOST_PATH>", cleaned)

    return cleaned
