"""Deterministic AST-based Python security sink and cryptography rules."""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence

from sec_review.parsing.helpers import (
    collect_import_aliases,
    extract_snippet,
    resolve_call_name,
)
from sec_review.parsing.models import ParsedFile
from sec_review.rules.base import RuleMetadata
from sec_review.schemas.findings import Confidence, Finding, Severity

_SUBPROCESS_FUNCS: frozenset[str] = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }
)
_PICKLE_FUNCS: frozenset[str] = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "cPickle.load",
        "cPickle.loads",
    }
)
_YAML_SAFE_LOADERS: frozenset[str] = frozenset({"SafeLoader", "CSafeLoader"})
_SECURITY_NAME_HINTS: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passwd",
    "key",
    "nonce",
    "salt",
    "otp",
    "session",
    "csrf",
)
_RANDOM_FUNCS: frozenset[str] = frozenset(
    {
        "random.random",
        "random.randint",
        "random.randrange",
        "random.choice",
        "random.choices",
    }
)


def _iter_calls(parsed_file: ParsedFile) -> Iterator[tuple[ast.Call, str | None]]:
    if parsed_file.ast_tree is None:
        return
    aliases = collect_import_aliases(parsed_file.ast_tree)
    for node in ast.walk(parsed_file.ast_tree):
        if isinstance(node, ast.Call):
            yield node, resolve_call_name(node, aliases)


def _node_lines(node: ast.AST) -> tuple[int, int]:
    start = getattr(node, "lineno", 1) or 1
    end = getattr(node, "end_lineno", start) or start
    return start, max(start, end)


def _make_finding(
    meta: RuleMetadata,
    parsed_file: ParsedFile,
    node: ast.AST,
    *,
    confidence: Confidence | None = None,
) -> Finding:
    start_line, end_line = _node_lines(node)
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        confidence=confidence or meta.confidence,
        cwe_id=meta.cwe_id,
        file_path=parsed_file.relative_path,
        start_line=start_line,
        end_line=end_line,
        snippet=extract_snippet(parsed_file, start_line, end_line),
        remediation=meta.remediation,
    )


def _sort_findings(findings: list[Finding]) -> tuple[Finding, ...]:
    return tuple(
        sorted(findings, key=lambda f: (f.file_path, f.start_line, f.end_line, f.rule_id))
    )


class DynamicCodeExecutionRule:
    """PY-SINK-001: Detect eval() and exec() calls."""

    metadata = RuleMetadata(
        rule_id="PY-SINK-001",
        title="Dynamic code execution via eval/exec",
        description="Detects calls to eval() or exec() which execute arbitrary Python code.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe_id="CWE-95",
        supported_languages=frozenset({"python"}),
        remediation="Replace eval() with ast.literal_eval() for literals or explicit parsing.",
        tags=frozenset({"python", "ast", "code-execution"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for node, name in _iter_calls(parsed_file):
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                findings.append(_make_finding(self.metadata, parsed_file, node))
        return _sort_findings(findings)


class DangerousSubprocessRule:
    """PY-SINK-002: Detect os.system/popen and subprocess calls with shell=True."""

    metadata = RuleMetadata(
        rule_id="PY-SINK-002",
        title="Dangerous shell command execution",
        description="Detects os.system/popen and subprocess calls invoked with shell=True.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe_id="CWE-78",
        supported_languages=frozenset({"python"}),
        remediation="Pass an argument list to subprocess.run() with shell=False.",
        tags=frozenset({"python", "ast", "command-injection"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for node, name in _iter_calls(parsed_file):
            if name in {"os.system", "os.popen"}:
                findings.append(_make_finding(self.metadata, parsed_file, node))
                continue
            if name in _SUBPROCESS_FUNCS:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        findings.append(_make_finding(self.metadata, parsed_file, node))
                        break
        return _sort_findings(findings)


class UnsafePickleRule:
    """PY-SINK-003: Detect unsafe pickle deserialization."""

    metadata = RuleMetadata(
        rule_id="PY-SINK-003",
        title="Unsafe pickle deserialization",
        description="Detects pickle.load/loads which can execute arbitrary code on untrusted data.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe_id="CWE-502",
        supported_languages=frozenset({"python"}),
        remediation="Use safe serialization formats such as JSON instead of pickle.",
        tags=frozenset({"python", "ast", "deserialization"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        findings: list[Finding] = []
        for node, name in _iter_calls(parsed_file):
            if name in _PICKLE_FUNCS:
                findings.append(_make_finding(self.metadata, parsed_file, node))
        return _sort_findings(findings)


def _loader_leaf_name(expr: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(expr, ast.Name):
        resolved = aliases.get(expr.id, expr.id)
        return resolved.rsplit(".", 1)[-1]
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


class UnsafeYamlLoadRule:
    """PY-SINK-004: Detect unsafe PyYAML loading (only SafeLoader/CSafeLoader are safe)."""

    metadata = RuleMetadata(
        rule_id="PY-SINK-004",
        title="Unsafe YAML deserialization",
        description="Detects yaml.unsafe_load() or yaml.load() without SafeLoader/CSafeLoader.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe_id="CWE-502",
        supported_languages=frozenset({"python"}),
        remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
        tags=frozenset({"python", "ast", "deserialization", "yaml"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        if parsed_file.ast_tree is None:
            return ()
        aliases = collect_import_aliases(parsed_file.ast_tree)
        findings: list[Finding] = []

        for node in ast.walk(parsed_file.ast_tree):
            if not isinstance(node, ast.Call):
                continue
            name = resolve_call_name(node, aliases)
            if name == "yaml.unsafe_load":
                findings.append(_make_finding(self.metadata, parsed_file, node))
                continue
            if name != "yaml.load":
                continue

            loader_expr: ast.expr | None = None
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader_expr = kw.value
                    break
            if loader_expr is None and len(node.args) >= 2:
                loader_expr = node.args[1]

            if loader_expr is None:
                findings.append(_make_finding(self.metadata, parsed_file, node))
                continue

            leaf = _loader_leaf_name(loader_expr, aliases)
            if leaf not in _YAML_SAFE_LOADERS:
                findings.append(_make_finding(self.metadata, parsed_file, node))

        return _sort_findings(findings)


def _is_dynamic_sql_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
    ):
        return True
    return False


class SqlInjectionRule:
    """PY-SINK-005: Detect dynamic SQL query construction in execute/executemany."""

    metadata = RuleMetadata(
        rule_id="PY-SINK-005",
        title="Potential SQL injection via string formatting",
        description="Detects f-strings, %, +, or .format() passed to SQL execute/executemany.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        cwe_id="CWE-89",
        supported_languages=frozenset({"python"}),
        remediation="Use parameterized queries instead of string formatting or concatenation.",
        tags=frozenset({"python", "ast", "sqli"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        if parsed_file.ast_tree is None:
            return ()
        findings: list[Finding] = []
        for node in ast.walk(parsed_file.ast_tree):
            if not isinstance(node, ast.Call):
                continue
            if not (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"execute", "executemany"}
            ):
                continue

            query_expr: ast.expr | None = node.args[0] if node.args else None
            if query_expr is None:
                for kw in node.keywords:
                    if kw.arg in {"sql", "query", "statement"}:
                        query_expr = kw.value
                        break
            if query_expr is not None and _is_dynamic_sql_expr(query_expr):
                findings.append(_make_finding(self.metadata, parsed_file, node))
        return _sort_findings(findings)


def _has_usedforsecurity_false(node: ast.Call) -> bool:
    return any(
        kw.arg == "usedforsecurity"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is False
        for kw in node.keywords
    )


def _is_security_context_node(target_names: Sequence[str]) -> bool:
    for name in target_names:
        lowered = name.lower()
        if any(hint in lowered for hint in _SECURITY_NAME_HINTS):
            return True
    return False


class WeakCryptographyRule:
    """PY-CRYPTO-001: Detect weak hashes (MD5/SHA1) and insecure PRNG in security contexts."""

    metadata = RuleMetadata(
        rule_id="PY-CRYPTO-001",
        title="Weak cryptographic hash or insecure PRNG",
        description="Detects MD5/SHA1 usage (without usedforsecurity=False) and random.* secrets.",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        cwe_id="CWE-327",
        supported_languages=frozenset({"python"}),
        remediation="Use SHA-256+ for hashing and the secrets module for cryptographic randomness.",
        tags=frozenset({"python", "ast", "crypto"}),
    )

    def evaluate(self, parsed_file: ParsedFile) -> Sequence[Finding]:
        if parsed_file.ast_tree is None:
            return ()
        aliases = collect_import_aliases(parsed_file.ast_tree)
        findings: list[Finding] = []
        seen_calls: set[int] = set()

        def _check_call(node: ast.Call, context_names: Sequence[str]) -> None:
            if id(node) in seen_calls:
                return
            name = resolve_call_name(node, aliases)
            if name in {"hashlib.md5", "hashlib.sha1"}:
                if not _has_usedforsecurity_false(node):
                    seen_calls.add(id(node))
                    findings.append(_make_finding(self.metadata, parsed_file, node))
                return
            if name == "hashlib.new" and node.args:
                arg0 = node.args[0]
                if (
                    isinstance(arg0, ast.Constant)
                    and isinstance(arg0.value, str)
                    and arg0.value.lower() in {"md5", "sha1"}
                    and not _has_usedforsecurity_false(node)
                ):
                    seen_calls.add(id(node))
                    findings.append(_make_finding(self.metadata, parsed_file, node))
                return
            if name in _RANDOM_FUNCS and _is_security_context_node(context_names):
                seen_calls.add(id(node))
                findings.append(
                    _make_finding(
                        self.metadata,
                        parsed_file,
                        node,
                        confidence=Confidence.MEDIUM,
                    )
                )

        # Walk assignments & functions first to capture security-named contexts for random.*
        for node in ast.walk(parsed_file.ast_tree):
            if isinstance(node, ast.Assign):
                target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                for sub in ast.walk(node.value):
                    if isinstance(sub, ast.Call):
                        _check_call(sub, target_names)
            elif isinstance(node, ast.FunctionDef):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        _check_call(sub, (node.name,))
            elif isinstance(node, ast.Call):
                _check_call(node, ())

        return _sort_findings(findings)


BUILTIN_PYTHON_RULES = (
    DynamicCodeExecutionRule(),
    DangerousSubprocessRule(),
    UnsafePickleRule(),
    UnsafeYamlLoadRule(),
    SqlInjectionRule(),
    WeakCryptographyRule(),
)
