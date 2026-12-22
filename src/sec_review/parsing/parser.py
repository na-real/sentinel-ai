"""Static-only Python AST parser with depth, size, and encoding guards.

This module is Security Boundary #2: it parses untrusted source text using
``ast.parse`` without ever executing or importing scanned code.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import PurePosixPath

from sec_review.ingestion.collector import CollectedFile
from sec_review.parsing.models import (
    ParseConfig,
    ParsedFile,
    ParseDiagnostic,
    ParseResult,
    ParseStatus,
    SourceLocationMetadata,
)

PYTHON_EXTENSIONS: frozenset[str] = frozenset({".py", ".pyi"})


def detect_language(relative_path: str) -> str:
    """Infer source language from a relative POSIX file path."""
    suffix = PurePosixPath(relative_path).suffix.lower()
    if suffix in PYTHON_EXTENSIONS:
        return "python"
    return "text"


def _exceeds_max_ast_depth(root: ast.AST, max_depth: int) -> bool:
    """Iteratively check AST nesting depth without using Python call-stack recursion."""
    stack: list[tuple[ast.AST, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            return True
        next_depth = depth + 1
        for child in ast.iter_child_nodes(node):
            stack.append((child, next_depth))
    return False


def _build_diagnostic(
    relative_path: str,
    status: ParseStatus,
    message: str,
    line: int | None = None,
    offset: int | None = None,
) -> ParseDiagnostic:
    return ParseDiagnostic(
        relative_path=relative_path,
        status=status,
        message=message,
        line=line,
        offset=offset,
    )


def parse_file(
    collected: CollectedFile,
    config: ParseConfig | None = None,
) -> ParsedFile:
    """Safely parse a single ``CollectedFile`` into an immutable ``ParsedFile``.

    Encoding & binary edge-case policy:
    - UTF-8 BOM (``\\ufeff``): stripped before ``ast.parse`` and recorded as ``utf-8-sig``.
    - Embedded null bytes (``\\x00``): rejected as ``ParseStatus.ENCODING_ERROR``.
    - Invalid UTF-8 surrogates: rejected as ``ParseStatus.ENCODING_ERROR``.
    - ``MemoryError``: never masked; propagated immediately to prevent unsafe continuation.
    """
    cfg = config or ParseConfig()
    language = detect_language(collected.relative_path)
    raw_content = collected.content

    if "\x00" in raw_content:
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.ENCODING_ERROR,
            "Source content contains embedded null bytes.",
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content="",
            lines=(),
            ast_tree=None,
            parse_status=ParseStatus.ENCODING_ERROR,
            syntax_error=diag,
            source_metadata=SourceLocationMetadata(
                line_count=0,
                size_bytes=collected.size_bytes,
                encoding="utf-8",
            ),
        )

    try:
        raw_content.encode("utf-8")
    except UnicodeEncodeError:
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.ENCODING_ERROR,
            "Source content contains invalid UTF-8 surrogate characters.",
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content="",
            lines=(),
            ast_tree=None,
            parse_status=ParseStatus.ENCODING_ERROR,
            syntax_error=diag,
            source_metadata=SourceLocationMetadata(
                line_count=0,
                size_bytes=collected.size_bytes,
                encoding="utf-8",
            ),
        )

    has_bom = raw_content.startswith("\ufeff")
    encoding = "utf-8-sig" if has_bom else "utf-8"
    normalized_content = raw_content.lstrip("\ufeff") if has_bom else raw_content
    lines = tuple(normalized_content.splitlines())
    metadata = SourceLocationMetadata(
        line_count=len(lines),
        size_bytes=collected.size_bytes,
        encoding=encoding,
    )

    if language != "python":
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content=normalized_content,
            lines=lines,
            ast_tree=None,
            parse_status=ParseStatus.SKIPPED_NON_PYTHON,
            syntax_error=None,
            source_metadata=metadata,
        )

    if collected.size_bytes > cfg.max_parse_bytes or (
        len(normalized_content.encode("utf-8")) > cfg.max_parse_bytes
    ):
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.OVERSIZED_INPUT,
            f"Python source exceeds max_parse_bytes ({cfg.max_parse_bytes}).",
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content=normalized_content,
            lines=lines,
            ast_tree=None,
            parse_status=ParseStatus.OVERSIZED_INPUT,
            syntax_error=diag,
            source_metadata=metadata,
        )

    try:
        tree = ast.parse(
            normalized_content,
            filename=collected.relative_path,
            type_comments=False,
        )
    except MemoryError:
        raise
    except RecursionError:
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.RECURSION_ERROR,
            "Python AST nesting exceeded parser recursion limit.",
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content=normalized_content,
            lines=lines,
            ast_tree=None,
            parse_status=ParseStatus.RECURSION_ERROR,
            syntax_error=diag,
            source_metadata=metadata,
        )
    except SyntaxError as exc:
        # Omit exc.text to prevent leaking sensitive source lines/secrets in diagnostics.
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.SYNTAX_ERROR,
            f"SyntaxError: {exc.msg}",
            line=exc.lineno,
            offset=exc.offset,
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content=normalized_content,
            lines=lines,
            ast_tree=None,
            parse_status=ParseStatus.SYNTAX_ERROR,
            syntax_error=diag,
            source_metadata=metadata,
        )
    except ValueError as exc:
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.ENCODING_ERROR,
            f"Parser value error: {type(exc).__name__}",
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content=normalized_content,
            lines=lines,
            ast_tree=None,
            parse_status=ParseStatus.ENCODING_ERROR,
            syntax_error=diag,
            source_metadata=metadata,
        )

    if _exceeds_max_ast_depth(tree, cfg.max_ast_depth):
        diag = _build_diagnostic(
            collected.relative_path,
            ParseStatus.RECURSION_ERROR,
            f"Python AST depth exceeds max_ast_depth ({cfg.max_ast_depth}).",
        )
        return ParsedFile(
            relative_path=collected.relative_path,
            language=language,
            content=normalized_content,
            lines=lines,
            ast_tree=None,
            parse_status=ParseStatus.RECURSION_ERROR,
            syntax_error=diag,
            source_metadata=metadata,
        )

    return ParsedFile(
        relative_path=collected.relative_path,
        language=language,
        content=normalized_content,
        lines=lines,
        ast_tree=tree,
        parse_status=ParseStatus.PARSED,
        syntax_error=None,
        source_metadata=metadata,
    )


def parse_files(
    files: Sequence[CollectedFile],
    config: ParseConfig | None = None,
) -> ParseResult:
    """Deterministically parse collected files with per-file fault isolation."""
    cfg = config or ParseConfig()
    parsed: list[ParsedFile] = []
    diagnostics: list[ParseDiagnostic] = []

    for collected in sorted(files, key=lambda item: item.relative_path):
        outcome = parse_file(collected, config=cfg)
        parsed.append(outcome)
        if outcome.syntax_error is not None:
            diagnostics.append(outcome.syntax_error)

    return ParseResult(files=tuple(parsed), diagnostics=tuple(diagnostics))
