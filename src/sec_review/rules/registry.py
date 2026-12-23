"""Deterministic rule registration, validation, and discovery."""

from __future__ import annotations

import re
from collections.abc import Set as AbstractSet

from sec_review.rules.base import BaseRule, RuleMetadata
from sec_review.schemas.findings import Severity

_CWE_PATTERN = re.compile(r"^CWE-\d+$")

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class DuplicateRuleError(ValueError):
    """Raised when registering a rule whose ``rule_id`` already exists."""


class InvalidRuleError(ValueError):
    """Raised when a rule violates the ``BaseRule`` or ``RuleMetadata`` contract."""


def _validate_rule(rule: object) -> BaseRule:
    if not isinstance(rule, BaseRule):
        raise InvalidRuleError("Rule must implement BaseRule (metadata + evaluate).")

    meta = getattr(rule, "metadata", None)
    if not isinstance(meta, RuleMetadata):
        raise InvalidRuleError("Rule.metadata must be an instance of RuleMetadata.")
    if not meta.rule_id or not meta.rule_id.strip():
        raise InvalidRuleError("RuleMetadata.rule_id must be non-empty.")
    if not meta.title or not meta.title.strip():
        raise InvalidRuleError(f"Rule {meta.rule_id}: title must be non-empty.")
    if not meta.remediation or not meta.remediation.strip():
        raise InvalidRuleError(f"Rule {meta.rule_id}: remediation must be non-empty.")
    if not meta.supported_languages:
        raise InvalidRuleError(f"Rule {meta.rule_id}: supported_languages must be non-empty.")
    if meta.cwe_id is not None and not _CWE_PATTERN.match(meta.cwe_id):
        raise InvalidRuleError(f"Rule {meta.rule_id}: invalid cwe_id '{meta.cwe_id}'.")
    return rule


class RuleRegistry:
    """Explicit registry for deterministic security rules (no auto-loaded plugins)."""

    def __init__(self) -> None:
        self._rules: dict[str, BaseRule] = {}

    def register(self, rule: BaseRule) -> None:
        """Validate and register a rule, rejecting duplicates and invalid contracts."""
        validated = _validate_rule(rule)
        rule_id = validated.metadata.rule_id
        if rule_id in self._rules:
            raise DuplicateRuleError(f"Duplicate rule_id registered: {rule_id}")
        self._rules[rule_id] = validated

    def get(self, rule_id: str) -> BaseRule | None:
        """Return a registered rule by ID, or ``None`` if absent."""
        return self._rules.get(rule_id)

    def list_rules(
        self,
        *,
        enabled_rules: AbstractSet[str] | None = None,
        disabled_rules: AbstractSet[str] = frozenset(),
        min_severity: Severity = Severity.INFO,
    ) -> tuple[BaseRule, ...]:
        """Return rules sorted deterministically by ``rule_id`` after filtering."""
        min_rank = _SEVERITY_RANK[min_severity]
        selected: list[BaseRule] = []
        for rule_id in sorted(self._rules):
            if enabled_rules is not None and rule_id not in enabled_rules:
                continue
            if rule_id in disabled_rules:
                continue
            rule = self._rules[rule_id]
            if _SEVERITY_RANK[rule.metadata.severity] < min_rank:
                continue
            selected.append(rule)
        return tuple(selected)


def discover_builtin_rules() -> RuleRegistry:
    """Explicitly register all built-in deterministic rules (never third-party plugins)."""
    from sec_review.rules.python_sinks import BUILTIN_PYTHON_RULES
    from sec_review.rules.secrets import BUILTIN_SECRET_RULES

    registry = RuleRegistry()
    for rule in (*BUILTIN_SECRET_RULES, *BUILTIN_PYTHON_RULES):
        registry.register(rule)
    return registry
