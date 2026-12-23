"""CLI thin adapter for Sentinel AI."""

from sec_review.cli.main import (
    EXIT_EXECUTION_ERROR,
    EXIT_FINDINGS,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    build_parser,
    main,
    run_cli,
)
from sec_review.reporting import JSON_SCHEMA_VERSION

__all__ = [
    "EXIT_EXECUTION_ERROR",
    "EXIT_FINDINGS",
    "EXIT_INVALID_INPUT",
    "EXIT_OK",
    "JSON_SCHEMA_VERSION",
    "build_parser",
    "main",
    "run_cli",
]
