"""Deterministic, ReDoS-safe secret detection rules with mandatory redaction."""

from __future__ import annotations

import re
from collections.abc import Sequence

from sec_review.parsing.models import ParsedFile
from sec_review.rules.base import RuleMetadata, redact_line_snippet
from sec_review.schemas.findings import Confidence, Finding, Severity

MAX_SECRET_LINE_CHARS = 4_096

_PLACEHOLDER_MARKERS: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "your_api_key",
        "your-api-key",
        "your_token",
        "your_password",
        "dummy",
        "sample",
        "test_secret",
        "test_password",
        "not_a_secret",
        "none",
        "null",
        "true",
        "false",
    }
)

_ENV_LOOKUP_HINTS = ("os.getenv(", "os.environ", "environ.get(", "getenv(")

# Linear, bounded regexes (no nested quantifiers) to prevent ReDoS.
_API_KEY_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"sk-[A-Za-z0-9_-]{16,128}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,64}"
    r")(?![A-Za-z0-9_])"
)
_API_KEY_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api_key|apikey|api_secret)\b\s*[:=]\s*['\"]([A-Za-z0-9_./+=-]{12,128})['\"]"
)
_PASSWORD_ASSIGN_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|db_pass|db_password|client_secret|secret_key)\b"
    r"\s*[:=]\s*['\"]([^'\"\r\n]{8,128})['\"]"
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"gh[pousr]_[A-Za-z0-9]{20,128}"
    r"|github_pat_[A-Za-z0-9_]{20,128}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,128}"
    r")(?![A-Za-z0-9_])"
)
_BEARER_TOKEN_RE = re.compile(r"\bBearer\s+([A-Za-z0-9._-]{16,256})\b")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)


def _is_placeholder_or_env(value: str, line: str) -> bool:
    lowered = value.strip().lower()
    if not lowered or lowered in _PLACEHOLDER_MARKERS:
        return True
    if lowered.startswith(("<", "${", "{{", "xxx")) or set(lowered) <= {"x", "*", "."}:
        return True
    line_lower = line.lower()
    return any(hint in line_lower for hint in _ENV_LOOKUP_HINTS)


def _iter_bounded_lines(parsed_file: ParsedFile) -> list[tuple[int, str]]:
    return [
        (idx, line[:MAX_SECRET_LINE_CHARS])
        for idx, line in enumerate(parsed_file.lines, start=1)
    ]


class HardcodedApiKeyRule:
    """SEC-001: Detect hardcoded API keys with redacted output."""

    metadata = RuleMetadata(
        rule_id="SEC-001",
        title="Hardcoded API key",
        description="Detects hardcoded vendor API keys or api_key literal assignments.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe_id="CWE-798",
        supported_languages=frozenset({"*"}),
        remediation=(
            "Remove hardcoded API keys and load them from environment variables or a vault."
        ),
        tags=frozenset({"secrets", "api-key"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for lineno, line in _iter_bounded_lines(parsed_file):
            matched_values: list[str] = []
            for match in _API_KEY_PREFIX_RE.finditer(line):
                matched_values.append(match.group(1))
            for match in _API_KEY_ASSIGN_RE.finditer(line):
                val = match.group(1)
                if val not in matched_values and not _is_placeholder_or_env(val, line):
                    matched_values.append(val)

            for secret_val in matched_values:
                if _is_placeholder_or_env(secret_val, line):
                    continue
                findings.append(
                    Finding(
                        rule_id=self.metadata.rule_id,
                        title=self.metadata.title,
                        severity=self.metadata.severity,
                        confidence=self.metadata.confidence,
                        cwe_id=self.metadata.cwe_id,
                        file_path=parsed_file.relative_path,
                        start_line=lineno,
                        end_line=lineno,
                        snippet=redact_line_snippet(line, secret_val),
                        remediation=self.metadata.remediation,
                    )
                )
        return tuple(findings)


class HardcodedPasswordRule:
    """SEC-002: Detect hardcoded password or secret literal assignments."""

    metadata = RuleMetadata(
        rule_id="SEC-002",
        title="Hardcoded password or secret",
        description="Detects literal string assignments to password or secret variables.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        cwe_id="CWE-798",
        supported_languages=frozenset({"*"}),
        remediation="Store passwords and secrets in a secrets manager or environment variables.",
        tags=frozenset({"secrets", "password"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for lineno, line in _iter_bounded_lines(parsed_file):
            for match in _PASSWORD_ASSIGN_RE.finditer(line):
                secret_val = match.group(1)
                if _is_placeholder_or_env(secret_val, line):
                    continue
                findings.append(
                    Finding(
                        rule_id=self.metadata.rule_id,
                        title=self.metadata.title,
                        severity=self.metadata.severity,
                        confidence=self.metadata.confidence,
                        cwe_id=self.metadata.cwe_id,
                        file_path=parsed_file.relative_path,
                        start_line=lineno,
                        end_line=lineno,
                        snippet=redact_line_snippet(line, secret_val),
                        remediation=self.metadata.remediation,
                    )
                )
        return tuple(findings)


class HardcodedTokenRule:
    """SEC-003: Detect hardcoded access or bearer tokens."""

    metadata = RuleMetadata(
        rule_id="SEC-003",
        title="Hardcoded access or bearer token",
        description="Detects hardcoded platform access tokens and bearer credentials.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe_id="CWE-798",
        supported_languages=frozenset({"*"}),
        remediation="Revoke the exposed token and inject credentials dynamically at runtime.",
        tags=frozenset({"secrets", "token"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for lineno, line in _iter_bounded_lines(parsed_file):
            matched: list[str] = [m.group(1) for m in _TOKEN_PREFIX_RE.finditer(line)]
            for match in _BEARER_TOKEN_RE.finditer(line):
                token_val = match.group(1)
                if token_val not in matched:
                    matched.append(token_val)

            for token_val in matched:
                if _is_placeholder_or_env(token_val, line):
                    continue
                findings.append(
                    Finding(
                        rule_id=self.metadata.rule_id,
                        title=self.metadata.title,
                        severity=self.metadata.severity,
                        confidence=self.metadata.confidence,
                        cwe_id=self.metadata.cwe_id,
                        file_path=parsed_file.relative_path,
                        start_line=lineno,
                        end_line=lineno,
                        snippet=redact_line_snippet(line, token_val),
                        remediation=self.metadata.remediation,
                    )
                )
        return tuple(findings)


class PrivateKeyRule:
    """SEC-004: Detect embedded private key headers."""

    metadata = RuleMetadata(
        rule_id="SEC-004",
        title="Embedded private key material",
        description="Detects PEM-encoded private key headers in source or config files.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        cwe_id="CWE-321",
        supported_languages=frozenset({"*"}),
        remediation="Remove private keys from source control and rotate compromised keys.",
        tags=frozenset({"secrets", "private-key"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for lineno, line in _iter_bounded_lines(parsed_file):
            match = _PRIVATE_KEY_RE.search(line)
            if match is None:
                continue
            findings.append(
                Finding(
                    rule_id=self.metadata.rule_id,
                    title=self.metadata.title,
                    severity=self.metadata.severity,
                    confidence=self.metadata.confidence,
                    cwe_id=self.metadata.cwe_id,
                    file_path=parsed_file.relative_path,
                    start_line=lineno,
                    end_line=lineno,
                    snippet=f"{match.group(0)} [REDACTED]",
                    remediation=self.metadata.remediation,
                )
            )
        return tuple(findings)


BUILTIN_SECRET_RULES = (
    HardcodedApiKeyRule(),
    HardcodedPasswordRule(),
    HardcodedTokenRule(),
    PrivateKeyRule(),
)
