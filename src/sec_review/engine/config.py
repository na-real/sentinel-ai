"""Configuration and diagnostic contracts for the core scanning engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sec_review.ingestion.collector import CollectionConfig
from sec_review.parsing.models import ParseConfig
from sec_review.schemas.findings import ScanReport, Severity


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Validated configuration controlling an end-to-end security scan."""

    target: str | Path
    collection: CollectionConfig = field(default_factory=CollectionConfig)
    parse: ParseConfig = field(default_factory=ParseConfig)
    enabled_rules: frozenset[str] | None = None
    disabled_rules: frozenset[str] = field(default_factory=frozenset)
    min_severity: Severity = Severity.INFO
    per_file_timeout_seconds: float = 2.0
    total_scan_timeout_seconds: float = 60.0
    max_findings: int = 5_000
    max_diagnostics: int = 500
    enable_plugins: bool = False
    enable_ai_review: bool = False

    def __post_init__(self) -> None:
        if self.per_file_timeout_seconds <= 0:
            raise ValueError("per_file_timeout_seconds must be > 0")
        if self.total_scan_timeout_seconds <= 0:
            raise ValueError("total_scan_timeout_seconds must be > 0")
        if self.max_findings < 1:
            raise ValueError("max_findings must be >= 1")
        if self.max_diagnostics < 1:
            raise ValueError("max_diagnostics must be >= 1")


@dataclass(frozen=True, slots=True)
class ScanDiagnostic:
    """Sanitized engine/parser/rule diagnostic (never contains host paths or secrets)."""

    stage: str
    relative_path: str
    rule_id: str | None
    message: str


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    """Complete result of a core engine scan run."""

    report: ScanReport
    diagnostics: tuple[ScanDiagnostic, ...] = field(default_factory=tuple)
    truncated: bool = False
