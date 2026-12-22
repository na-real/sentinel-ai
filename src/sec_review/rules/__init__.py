"""Deterministic security detection rules and rule registry."""

from sec_review.rules.base import (
    REDACTION_MARKER,
    BaseRule,
    RuleMetadata,
    redact_line_snippet,
    redact_secret,
)
from sec_review.rules.python_sinks import (
    BUILTIN_PYTHON_RULES,
    DangerousSubprocessRule,
    DynamicCodeExecutionRule,
    SqlInjectionRule,
    UnsafePickleRule,
    UnsafeYamlLoadRule,
    WeakCryptographyRule,
)
from sec_review.rules.registry import (
    DuplicateRuleError,
    InvalidRuleError,
    RuleRegistry,
    discover_builtin_rules,
)
from sec_review.rules.secrets import (
    BUILTIN_SECRET_RULES,
    HardcodedApiKeyRule,
    HardcodedPasswordRule,
    HardcodedTokenRule,
    PrivateKeyRule,
)

__all__ = [
    "BUILTIN_PYTHON_RULES",
    "BUILTIN_SECRET_RULES",
    "REDACTION_MARKER",
    "BaseRule",
    "DangerousSubprocessRule",
    "DuplicateRuleError",
    "DynamicCodeExecutionRule",
    "HardcodedApiKeyRule",
    "HardcodedPasswordRule",
    "HardcodedTokenRule",
    "InvalidRuleError",
    "PrivateKeyRule",
    "RuleMetadata",
    "RuleRegistry",
    "SqlInjectionRule",
    "UnsafePickleRule",
    "UnsafeYamlLoadRule",
    "WeakCryptographyRule",
    "discover_builtin_rules",
    "redact_line_snippet",
    "redact_secret",
]
