"""Canonical Finding and ScanReport Pydantic models.

Every analyzer—regex secret checks, AST sink rules, or future LLM reviewers—
must emit instances of ``Finding`` aggregated into a ``ScanReport``.
"""

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

MAX_SNIPPET_LENGTH = 2000


class Severity(StrEnum):
    """Standardized security finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    """How certain the analyzer is that a finding is a true positive."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Finding(BaseModel):
    """A single security or code-quality issue detected in scanned source code."""

    model_config = ConfigDict(frozen=True, str_strip_whitespace=True)

    rule_id: str = Field(..., min_length=1, description="Stable rule identifier, e.g. SEC-001.")
    title: str = Field(..., min_length=1, description="Short human-readable issue summary.")
    severity: Severity = Field(..., description="Impact severity of the issue.")
    confidence: Confidence = Field(
        default=Confidence.HIGH,
        description="Analyzer confidence level.",
    )
    cwe_id: str | None = Field(
        default=None,
        pattern=r"^CWE-\d+$",
        description="Optional Common Weakness Enumeration ID (e.g. CWE-95).",
    )
    file_path: str = Field(..., min_length=1, description="Relative path to the scanned file.")
    start_line: int = Field(..., ge=1, description="1-based starting line number.")
    end_line: int = Field(..., ge=1, description="1-based ending line number.")
    snippet: str = Field(
        default="",
        max_length=MAX_SNIPPET_LENGTH,
        description="Relevant code excerpt (redacted if sensitive).",
    )
    remediation: str = Field(..., min_length=1, description="Actionable fix guidance.")

    @model_validator(mode="after")
    def _validate_line_range(self) -> "Finding":
        if self.end_line < self.start_line:
            raise ValueError(
                f"end_line ({self.end_line}) must be >= start_line ({self.start_line})"
            )
        return self


class ScanReport(BaseModel):
    """Aggregated output produced by a single scanner run."""

    model_config = ConfigDict(str_strip_whitespace=True)

    scan_id: str = Field(default_factory=lambda: str(uuid4()))
    target: str = Field(..., min_length=1, description="Scanned directory or file target.")
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    files_scanned: int = Field(default=0, ge=0)
    files_skipped: int = Field(default=0, ge=0)
    findings: list[Finding] = Field(default_factory=list)

    @computed_field
    @property
    def total_findings(self) -> int:
        """Total number of findings in this report."""
        return len(self.findings)

    @computed_field
    @property
    def severity_counts(self) -> dict[str, int]:
        """Count of findings grouped by severity level."""
        counts = {level.value: 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts
