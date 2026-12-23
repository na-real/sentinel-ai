"""Pydantic request and response schemas for the FastAPI adapter."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from sec_review.schemas.findings import ScanReport, Severity


class HealthResponse(BaseModel):
    """Minimal health check response."""

    status: Literal["ok"] = "ok"
    version: str


class InlineFile(BaseModel):
    """A single source file submitted inline for scanning."""

    relative_path: str = Field(..., min_length=1, max_length=256)
    content: str = Field(..., max_length=512 * 1024)

    @field_validator("relative_path")
    @classmethod
    def _validate_relative_path(cls, value: str) -> str:
        if "\x00" in value or "\\" in value or value.startswith("/"):
            raise ValueError("relative_path must be a clean relative POSIX path.")
        if ":" in value:
            raise ValueError("relative_path must not contain drive letters.")
        posix = PurePosixPath(value)
        if posix.is_absolute() or any(part in {"", ".", ".."} for part in posix.parts):
            raise ValueError("relative_path must not contain traversal segments.")
        return posix.as_posix()


class ScanRequest(BaseModel):
    """Scan request accepting either an allowlisted server target or inline files."""

    target: str | None = Field(default=None, min_length=1, max_length=512)
    files: list[InlineFile] | None = Field(default=None, max_length=100)
    min_severity: Severity = Severity.INFO
    enabled_rules: list[str] | None = Field(default=None, max_length=200)
    disabled_rules: list[str] = Field(default_factory=list, max_length=200)
    max_findings: int = Field(default=500, ge=1, le=5_000)
    per_file_timeout_seconds: float = Field(default=2.0, gt=0, le=30.0)
    total_scan_timeout_seconds: float = Field(default=30.0, gt=0, le=120.0)

    @model_validator(mode="after")
    def _validate_source_choice(self) -> ScanRequest:
        has_target = self.target is not None
        has_files = self.files is not None and len(self.files) > 0
        if has_target == has_files:
            raise ValueError("Provide either 'target' or non-empty 'files', but not both.")
        return self


class ScanDiagnosticPayload(BaseModel):
    """Sanitized diagnostic entry exposed by the HTTP API."""

    stage: str
    relative_path: str
    rule_id: str | None = None
    message: str


class ScanApiResponse(BaseModel):
    """Top-level JSON response for ``POST /scan``."""

    report: ScanReport
    diagnostics: list[ScanDiagnosticPayload] = Field(default_factory=list)
    truncated: bool = False
