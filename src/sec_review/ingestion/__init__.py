"""Safe file discovery and untrusted-code boundary guards."""

from sec_review.ingestion.collector import (
    CollectedFile,
    CollectionConfig,
    CollectionResult,
    SkippedFile,
    collect_files,
)

__all__ = [
    "CollectedFile",
    "CollectionConfig",
    "CollectionResult",
    "SkippedFile",
    "collect_files",
]
