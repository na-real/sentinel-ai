"""Data contracts for static Python AST parsing."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from enum import StrEnum


class ParseStatus(StrEnum):
    """Outcome status for parsing a single collected file."""

    PARSED = "parsed"
    SYNTAX_ERROR = "syntax_error"
    RECURSION_ERROR = "recursion_error"
    SKIPPED_NON_PYTHON = "skipped_non_python"
    OVERSIZED_INPUT = "oversized_input"
    ENCODING_ERROR = "encoding_error"


@dataclass(frozen=True, slots=True)
class ParseConfig:
    """Resource and safety bounds for static AST parsing."""

    max_parse_bytes: int = 512 * 1024
    max_ast_depth: int = 250
    max_snippet_chars: int = 2_000

    def __post_init__(self) -> None:
        if self.max_parse_bytes < 1:
            raise ValueError("max_parse_bytes must be >= 1")
        if self.max_ast_depth < 1:
            raise ValueError("max_ast_depth must be >= 1")
        if self.max_snippet_chars < 1:
            raise ValueError("max_snippet_chars must be >= 1")


@dataclass(frozen=True, slots=True)
class SourceLocationMetadata:
    """Source-level metadata for a parsed or skipped file."""

    line_count: int
    size_bytes: int
    encoding: str = "utf-8"


@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    """Sanitized parse diagnostic (never contains host paths or secret text)."""

    relative_path: str
    status: ParseStatus
    message: str
    line: int | None = None
    offset: int | None = None


@dataclass(frozen=True, slots=True)
class ParsedFile:
    """Immutable representation of a file after the parsing stage."""

    relative_path: str
    language: str
    content: str
    lines: tuple[str, ...]
    ast_tree: ast.Module | None
    parse_status: ParseStatus
    syntax_error: ParseDiagnostic | None
    source_metadata: SourceLocationMetadata


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Aggregated output of parsing a batch of collected files."""

    files: tuple[ParsedFile, ...] = field(default_factory=tuple)
    diagnostics: tuple[ParseDiagnostic, ...] = field(default_factory=tuple)
