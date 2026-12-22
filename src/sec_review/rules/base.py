"""Base rule contracts and shared secret-redaction helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from sec_review.parsing.models import ParsedFile
from sec_review.schemas.findings import Confidence, Finding, Severity

REDACTION_MARKER = "***REDACTED***"


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    """Immutable metadata describing a deterministic security detection rule."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    cwe_id: str | None
    supported_languages: frozenset[str]
    remediation: str
    tags: frozenset[str] = field(default_factory=frozenset)


@runtime_checkable
class BaseRule(Protocol):
    """Protocol that every deterministic security rule must satisfy."""

    @property
    def metadata(self) -> RuleMetadata: ...

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]: ...


def redact_secret(value: str, prefix_chars: int = 4) -> str:
    """Mask a secret value, preserving at most a short non-sensitive prefix."""
    if prefix_chars < 0:
        raise ValueError("prefix_chars must be >= 0")
    if len(value) <= prefix_chars + 4:
        return REDACTION_MARKER
    return f"{value[:prefix_chars]}{REDACTION_MARKER}"


def redact_line_snippet(
    line: str,
    secret_value: str,
    max_chars: int = 200,
) -> str:
    """Replace ``secret_value`` in ``line`` with a redacted placeholder and bound length."""
    masked = line.replace(secret_value, redact_secret(secret_value)) if secret_value else line
    stripped = masked.strip()
    if len(stripped) <= max_chars:
        return stripped
    if max_chars <= 3:
        return stripped[:max_chars]
    return stripped[: max_chars - 3] + "..."
