"""Tests for static Python AST parsing, fault isolation, and AST helpers."""

import ast
from pathlib import Path

import pytest

from sec_review.ingestion.collector import CollectedFile
from sec_review.parsing import (
    ParseConfig,
    ParseStatus,
    collect_import_aliases,
    extract_snippet,
    parse_file,
    parse_files,
    resolve_call_name,
)


def _collected(path: str, content: str) -> CollectedFile:
    return CollectedFile(
        relative_path=path,
        content=content,
        size_bytes=len(content.encode("utf-8", errors="surrogatepass")),
    )


def test_parses_valid_python_and_empty_files() -> None:
    valid = _collected("app/main.py", "def greet(name: str) -> str:\n    return f'hi {name}'\n")
    empty = _collected("app/empty.py", "")

    res = parse_files([valid, empty])
    assert len(res.files) == 2
    assert res.diagnostics == ()

    # Deterministic ordering by relative_path
    assert [f.relative_path for f in res.files] == ["app/empty.py", "app/main.py"]
    empty_pf, valid_pf = res.files
    assert empty_pf.parse_status == ParseStatus.PARSED
    assert isinstance(empty_pf.ast_tree, ast.Module)
    assert empty_pf.source_metadata.line_count == 0

    assert valid_pf.parse_status == ParseStatus.PARSED
    assert valid_pf.language == "python"
    assert valid_pf.source_metadata.line_count == 2
    assert valid_pf.lines == ("def greet(name: str) -> str:", "    return f'hi {name}'")


def test_isolates_syntax_error_and_sanitizes_diagnostic() -> None:
    bad = _collected("bad.py", "SECRET = 'sk-12345'\nif True print('broken')\n")
    good = _collected("good.py", "x = 1\n")

    res = parse_files([bad, good])
    assert len(res.files) == 2
    bad_pf, good_pf = res.files

    assert bad_pf.parse_status == ParseStatus.SYNTAX_ERROR
    assert bad_pf.ast_tree is None
    assert bad_pf.syntax_error is not None
    assert bad_pf.syntax_error.line == 2
    assert "sk-12345" not in bad_pf.syntax_error.message
    assert good_pf.parse_status == ParseStatus.PARSED
    assert good_pf.ast_tree is not None


def test_handles_deeply_nested_ast_without_crashing() -> None:
    # Exceeds ParseConfig.max_ast_depth iteratively without triggering Python RecursionError
    depth_60 = ("[" * 60) + "1" + ("]" * 60)
    pf_depth = parse_file(
        _collected("nested.py", f"x = {depth_60}\n"),
        ParseConfig(max_ast_depth=20),
    )
    assert pf_depth.parse_status == ParseStatus.RECURSION_ERROR
    assert pf_depth.ast_tree is None
    assert pf_depth.syntax_error is not None

    # Extreme nesting that triggers CPython's own ast.parse RecursionError / MemoryError guard
    extreme = ("[" * 1_500) + "1" + ("]" * 1_500)
    pf_extreme = parse_file(_collected("extreme.py", f"x = {extreme}\n"))
    assert pf_extreme.parse_status in {ParseStatus.RECURSION_ERROR, ParseStatus.SYNTAX_ERROR}
    assert pf_extreme.ast_tree is None


def test_propagates_memory_error_without_masking(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> ast.Module:
        raise MemoryError("simulated OOM")

    monkeypatch.setattr(ast, "parse", boom)
    with pytest.raises(MemoryError, match="simulated OOM"):
        parse_file(_collected("oom.py", "x = 1\n"))


def test_rejects_oversized_input_and_invalid_parse_config() -> None:
    with pytest.raises(ValueError):
        ParseConfig(max_parse_bytes=0)
    with pytest.raises(ValueError):
        ParseConfig(max_ast_depth=0)
    with pytest.raises(ValueError):
        ParseConfig(max_snippet_chars=0)

    pf = parse_file(_collected("big.py", "x = 1\n" * 20), ParseConfig(max_parse_bytes=20))
    assert pf.parse_status == ParseStatus.OVERSIZED_INPUT
    assert pf.ast_tree is None
    assert pf.syntax_error is not None


def test_handles_utf8_bom_invalid_utf8_and_null_bytes() -> None:
    bom_pf = parse_file(_collected("bom.py", "\ufeffx = 1\n"))
    assert bom_pf.parse_status == ParseStatus.PARSED
    assert bom_pf.source_metadata.encoding == "utf-8-sig"
    assert isinstance(bom_pf.ast_tree, ast.Module)

    null_pf = parse_file(_collected("null.py", "x = 1\x00\n"))
    assert null_pf.parse_status == ParseStatus.ENCODING_ERROR
    assert null_pf.ast_tree is None

    surrogate_pf = parse_file(_collected("bad_utf8.py", "x = '\ud800'\n"))
    assert surrogate_pf.parse_status == ParseStatus.ENCODING_ERROR
    assert surrogate_pf.ast_tree is None


def test_skips_non_python_files_cleanly() -> None:
    md_pf = parse_file(_collected("README.md", "# Title\nsecret = 123\n"))
    assert md_pf.parse_status == ParseStatus.SKIPPED_NON_PYTHON
    assert md_pf.language == "text"
    assert md_pf.ast_tree is None
    assert md_pf.lines == ("# Title", "secret = 123")


def test_conservative_import_alias_and_call_resolution() -> None:
    src = (
        "import subprocess as sp\n"
        "from os import system as sys_exec\n"
        "eval('1')\n"
        "sp.run(['ls'])\n"
        "sys_exec('echo hi')\n"
        "a.b.c()\n"
        "funcs[0]()\n"
    )
    pf = parse_file(_collected("calls.py", src))
    assert pf.ast_tree is not None
    aliases = collect_import_aliases(pf.ast_tree)
    assert aliases["sp"] == "subprocess"
    assert aliases["sys_exec"] == "os.system"

    calls = [node for node in ast.walk(pf.ast_tree) if isinstance(node, ast.Call)]
    resolved = [resolve_call_name(c, aliases) for c in calls]
    assert "eval" in resolved
    assert "subprocess.run" in resolved
    assert "os.system" in resolved
    assert "a.b.c" in resolved
    assert None in resolved


def test_source_line_accuracy_and_snippet_boundaries() -> None:
    pf = parse_file(_collected("lines.py", "line1 = 1\nline2 = 2\nline3 = 3\n"))
    assert extract_snippet(pf, 2, 2) == "line2 = 2"
    assert extract_snippet(pf, 2, 99) == "line2 = 2\nline3 = 3"
    assert extract_snippet(pf, 10, 12) == ""
    assert extract_snippet(pf, 2, 1) == ""
    assert extract_snippet(pf, 1, 3, max_chars=12) == "line1 = 1..."


def test_deterministic_output_and_zero_code_execution(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    evil_code = (
        f"from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('pwned', encoding='utf-8')\n"
        f"raise RuntimeError('must not execute')\n"
    )
    files = [_collected("z.py", evil_code), _collected("a.py", "x = 1\n")]
    res1 = parse_files(files)
    res2 = parse_files(list(reversed(files)))

    assert not marker.exists()
    assert [f.relative_path for f in res1.files] == ["a.py", "z.py"]
    assert [f.relative_path for f in res2.files] == ["a.py", "z.py"]
    assert [f.parse_status for f in res1.files] == [f.parse_status for f in res2.files]
