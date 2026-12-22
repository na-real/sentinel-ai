"""Tests for the thin, hardened CLI adapter."""

import importlib
import io
import json
from pathlib import Path

import pytest

from sec_review import __version__
from sec_review.cli import (
    EXIT_EXECUTION_ERROR,
    EXIT_FINDINGS,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    JSON_SCHEMA_VERSION,
    run_cli,
)
from sec_review.rules import REDACTION_MARKER


def test_help_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_cli(["--help"]) == EXIT_OK
    help_out = capsys.readouterr().out
    assert "sec-review" in help_out
    assert "scan" in help_out

    assert run_cli(["--version"]) == EXIT_OK
    ver_out = capsys.readouterr().out
    assert __version__ in ver_out


def test_clean_and_vulnerable_text_scans_with_secret_redaction(tmp_path: Path) -> None:
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "ok.py").write_text("x = 1 + 2\n", encoding="utf-8")

    out = io.StringIO()
    err = io.StringIO()
    assert run_cli(["scan", str(clean_dir)], stdout=out, stderr=err) == EXIT_OK
    assert "No findings detected." in out.getvalue()

    vuln_dir = tmp_path / "vuln"
    vuln_dir.mkdir()
    secret = "sk-" + "cli-1234567890abcdef12345678"
    (vuln_dir / "app.py").write_text(f'API_KEY = "{secret}"\neval(x)\n', encoding="utf-8")

    out2 = io.StringIO()
    err2 = io.StringIO()
    assert run_cli(["scan", str(vuln_dir)], stdout=out2, stderr=err2) == EXIT_FINDINGS
    text = out2.getvalue()
    assert "SEC-001" in text
    assert "PY-SINK-001" in text
    assert secret not in text
    assert REDACTION_MARKER in text


def test_json_output_schema_and_pure_stdout_with_diagnostics(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = "ghp" + "_1234567890abcdef1234567890abcdef"
    (repo / "broken.py").write_text(f'TOKEN = "{secret}"\nif True print(1)\n', encoding="utf-8")

    out = io.StringIO()
    err = io.StringIO()
    code = run_cli(["scan", str(repo), "--format", "json"], stdout=out, stderr=err)
    assert code == EXIT_FINDINGS

    # stdout must be pure JSON even when parser diagnostics exist
    parsed = json.loads(out.getvalue())
    assert parsed["schema_version"] == JSON_SCHEMA_VERSION
    assert parsed["tool_version"] == __version__
    assert parsed["report"]["target"] == "repo"
    assert parsed["report"]["total_findings"] == 1
    assert len(parsed["diagnostics"]) == 1
    assert parsed["diagnostics"][0]["stage"] == "parse"
    assert secret not in out.getvalue()
    assert str(tmp_path) not in out.getvalue()


def test_min_severity_and_fail_on_are_independent(tmp_path: Path) -> None:
    repo = tmp_path / "proj"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'data')\n", encoding="utf-8")

    # Medium finding reported, but --fail-on high exits 0
    out = io.StringIO()
    err = io.StringIO()
    code = run_cli(
        ["scan", str(repo), "--format", "json", "--min-severity", "medium", "--fail-on", "high"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_OK
    assert json.loads(out.getvalue())["report"]["total_findings"] == 1

    # Filtered out by --min-severity high -> 0 reported -> exits 0 even with --fail-on medium
    out2 = io.StringIO()
    code2 = run_cli(
        ["scan", str(repo), "--format", "json", "--min-severity", "high", "--fail-on", "medium"],
        stdout=out2,
        stderr=err,
    )
    assert code2 == EXIT_OK
    assert json.loads(out2.getvalue())["report"]["total_findings"] == 0


def test_error_handling_exit_codes_2_and_3(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = io.StringIO()
    err = io.StringIO()
    assert (
        run_cli(["scan", str(tmp_path / "missing")], stdout=out, stderr=err) == EXIT_INVALID_INPUT
    )
    assert "Error:" in err.getvalue()

    err_args = io.StringIO()
    assert run_cli(["scan", str(tmp_path), "--max-files", "0"], stdout=out, stderr=err_args) == 2

    err_unknown = io.StringIO()
    assert run_cli(["--unknown-flag"], stdout=out, stderr=err_unknown) == EXIT_INVALID_INPUT

    cli_main = importlib.import_module("sec_review.cli.main")

    def boom(_cfg: object) -> object:
        raise RuntimeError(f"internal host path {tmp_path}")

    monkeypatch.setattr(cli_main, "scan", boom)
    err_exec = io.StringIO()
    code = run_cli(["scan", str(tmp_path)], stdout=out, stderr=err_exec)
    assert code == EXIT_EXECUTION_ERROR
    assert "Scan failed: RuntimeError" in err_exec.getvalue()
    assert str(tmp_path) not in err_exec.getvalue()


def test_output_file_creation_force_and_symlink_junction_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

    report_file = tmp_path / "out" / "report.json"
    out = io.StringIO()
    err = io.StringIO()

    assert (
        run_cli(
            ["scan", str(repo), "--format", "json", "--output", str(report_file)],
            stdout=out,
            stderr=err,
        )
        == EXIT_OK
    )
    assert out.getvalue() == ""
    assert json.loads(report_file.read_text(encoding="utf-8"))["schema_version"] == "1.0.0"

    # Refuses overwrite without --force
    err2 = io.StringIO()
    assert (
        run_cli(
            ["scan", str(repo), "--format", "json", "--output", str(report_file)],
            stdout=out,
            stderr=err2,
        )
        == EXIT_INVALID_INPUT
    )
    assert "--force" in err2.getvalue()

    # Overwrites when --force is passed
    assert (
        run_cli(
            ["scan", str(repo), "--format", "json", "--output", str(report_file), "--force"],
            stdout=out,
            stderr=err2,
        )
        == EXIT_OK
    )

    # Rejects directory destination
    assert (
        run_cli(["scan", str(repo), "--output", str(tmp_path)], stdout=out, stderr=err2)
        == EXIT_INVALID_INPUT
    )

    # Rejects symlink destination
    sym_out = tmp_path / "sym.json"
    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "sym.json":
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    assert (
        run_cli(["scan", str(repo), "--output", str(sym_out)], stdout=out, stderr=err2)
        == EXIT_INVALID_INPUT
    )

    # Rejects junction destination when Path.is_junction exists
    if hasattr(Path, "is_junction"):
        junc_out = tmp_path / "junc.json"
        orig_is_junction = Path.is_junction

        def fake_is_junction(self: Path) -> bool:
            if self.name == "junc.json":
                return True
            return orig_is_junction(self)

        monkeypatch.setattr(Path, "is_junction", fake_is_junction)
        assert (
            run_cli(["scan", str(repo), "--output", str(junc_out)], stdout=out, stderr=err2)
            == EXIT_INVALID_INPUT
        )


def test_windows_style_paths_with_spaces(tmp_path: Path) -> None:
    spaced = tmp_path / "My Project Dir"
    spaced.mkdir()
    (spaced / "app.py").write_text("eval('1')\n", encoding="utf-8")

    out = io.StringIO()
    err = io.StringIO()
    code = run_cli(["scan", str(spaced), "--format", "json"], stdout=out, stderr=err)
    assert code == EXIT_FINDINGS
    data = json.loads(out.getvalue())
    assert data["report"]["target"] == "My Project Dir"
    assert data["report"]["total_findings"] == 1


def test_cli_sarif_output_stdout_and_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = "sk-" + "sarif-1234567890abcdef123456"
    (repo / "app.py").write_text(f'API_KEY = "{secret}"\neval(x)\n', encoding="utf-8")

    out = io.StringIO()
    err = io.StringIO()
    code = run_cli(["scan", str(repo), "--format", "sarif"], stdout=out, stderr=err)
    assert code == EXIT_FINDINGS

    sarif_doc = json.loads(out.getvalue())
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == 2
    assert secret not in out.getvalue()
    assert str(tmp_path) not in out.getvalue()

    sarif_file = tmp_path / "out.sarif"
    assert (
        run_cli(
            ["scan", str(repo), "--format", "sarif", "--output", str(sarif_file)],
            stdout=io.StringIO(),
            stderr=err,
        )
        == EXIT_FINDINGS
    )
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_output_file_atomic_overwrite_preserves_original_and_cleans_temp_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

    target_file = tmp_path / "report.json"
    target_file.write_text('{"original": true}\n', encoding="utf-8")

    # Simulate os.replace failure; original file must remain intact and no .tmp files left behind
    def failing_replace(_src: object, _dst: object) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", failing_replace)
    out = io.StringIO()
    err = io.StringIO()
    code = run_cli(
        ["scan", str(repo), "--format", "json", "--output", str(target_file), "--force"],
        stdout=out,
        stderr=err,
    )
    assert code == EXIT_INVALID_INPUT
    assert target_file.read_text(encoding="utf-8") == '{"original": true}\n'
    assert list(tmp_path.glob(".sec-review-*.tmp")) == []


def test_output_file_rejects_special_file_and_symlink_race(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

    # Non-regular special file (e.g. FIFO/device) rejected when is_file() is False
    special = tmp_path / "special.fifo"
    special.write_text("placeholder", encoding="utf-8")
    orig_is_file = Path.is_file

    def fake_is_file(self: Path) -> bool:
        if self.name == "special.fifo":
            return False
        return orig_is_file(self)

    monkeypatch.setattr(Path, "is_file", fake_is_file)
    out = io.StringIO()
    err = io.StringIO()
    assert (
        run_cli(
            ["scan", str(repo), "--output", str(special), "--force"],
            stdout=out,
            stderr=err,
        )
        == EXIT_INVALID_INPUT
    )

    # Simulated O_EXCL FileExistsError race when --force is omitted
    race_target = tmp_path / "raced.json"
    orig_open = os.open

    def racing_open(path: object, flags: int, mode: int = 0o777) -> int:
        if Path(str(path)).name == "raced.json" and (flags & os.O_EXCL):
            raise FileExistsError("raced symlink or file appeared")
        return orig_open(path, flags, mode)

    monkeypatch.setattr(os, "open", racing_open)
    assert (
        run_cli(["scan", str(repo), "--output", str(race_target)], stdout=out, stderr=err)
        == EXIT_INVALID_INPUT
    )
    assert not race_target.exists()
