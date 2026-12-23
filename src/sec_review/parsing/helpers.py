"""Syntactic AST and source-location helpers for downstream security rules.

Note on resolution scope:
    ``collect_import_aliases`` and ``resolve_call_name`` perform *conservative
    syntactic resolution* over module-level/AST import statements and static
    attribute chains. They do not perform full semantic type inference,
    control-flow-sensitive shadowing, or dynamic dispatch resolution.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping

from sec_review.parsing.models import ParsedFile


def extract_snippet(
    parsed_file: ParsedFile,
    start_line: int,
    end_line: int,
    max_chars: int = 2_000,
) -> str:
    """Extract a bounded 1-based line slice from ``parsed_file.lines``."""
    if max_chars < 1:
        raise ValueError("max_chars must be >= 1")
    if not parsed_file.lines or start_line < 1 or end_line < start_line:
        return ""

    total_lines = len(parsed_file.lines)
    if start_line > total_lines:
        return ""

    clamped_start = start_line - 1
    clamped_end = min(end_line, total_lines)
    joined = "\n".join(parsed_file.lines[clamped_start:clamped_end])
    if len(joined) <= max_chars:
        return joined
    if max_chars <= 3:
        return joined[:max_chars]
    return joined[: max_chars - 3] + "..."


def collect_import_aliases(tree: ast.Module) -> dict[str, str]:
    """Build a conservative syntactic mapping of local names to imported targets.

    Iterates iteratively over ``ast.walk`` (non-recursive) to map ``import`` and
    ``from ... import ...`` bindings.
    """
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".", 1)[0]
                target = alias.name if alias.asname else local_name
                aliases[local_name] = target
        elif isinstance(node, ast.ImportFrom):
            if not node.module:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{node.module}.{alias.name}"
    return aliases


def resolve_call_name(
    node: ast.Call,
    aliases: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve a static ``ast.Call`` target into a dotted syntactic name.

    Returns ``None`` for dynamic callables (e.g. subscript or call-result calls).
    """
    alias_map = aliases or {}
    parts: list[str] = []
    curr: ast.expr = node.func

    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value

    if not isinstance(curr, ast.Name):
        return None

    parts.append(curr.id)
    parts.reverse()
    root = parts[0]
    resolved_root = alias_map.get(root, root)
    if len(parts) == 1:
        return resolved_root
    return f"{resolved_root}.{'.'.join(parts[1:])}"
