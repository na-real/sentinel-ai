"""FastAPI thin adapter for Sentinel AI."""

from sec_review.api.app import create_app
from sec_review.api.schemas import (
    HealthResponse,
    InlineFile,
    ScanApiResponse,
    ScanDiagnosticPayload,
    ScanRequest,
)
from sec_review.api.security import ApiSettings

__all__ = [
    "ApiSettings",
    "HealthResponse",
    "InlineFile",
    "ScanApiResponse",
    "ScanDiagnosticPayload",
    "ScanRequest",
    "create_app",
]
