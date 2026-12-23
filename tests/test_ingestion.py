"""Tests for safe file ingestion and untrusted-code boundary guards."""

import subprocess
import sys
from pathlib import Path

import pytest

from sec_review.ingestion import CollectionConfig, collect_files


def test_collects_valid_files_with_posix_paths(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")

    result = collect_files(tmp_path)

    paths = [f.relative_path for f in result.files]
    assert paths == ["README.md", "app/main.py"]
    assert result.skipped == ()


def test_prunes_ignored_directories(tmp_path: Path) -> None:
    for ignored in (".git", ".venv", "node_modules", "__pycache__"):
        d = tmp_path / ignored
        d.mkdir()
        (d / "secret.py").write_text("API_KEY = '123'\n", encoding="utf-8")

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    result = collect_files(tmp_path)
    assert [f.relative_path for f in result.files] == ["app.py"]


def test_respects_gitignore_patterns(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("*.log\nignored_dir/\nlocal/dev.py\n", encoding="utf-8")
    (tmp_path / "debug.log").write_text("log data", encoding="utf-8")
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "a.py").write_text("x = 1", encoding="utf-8")
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "dev.py").write_text("x = 2", encoding="utf-8")
    (tmp_path / "local" / "prod.py").write_text("x = 3", encoding="utf-8")

    result = collect_files(tmp_path)

    assert [f.relative_path for f in result.files] == [".gitignore", "local/prod.py"]
    skipped_map = {s.relative_path: s.reason for s in result.skipped}
    assert skipped_map["debug.log"] == "gitignored"
    assert skipped_map["local/dev.py"] == "gitignored"


def test_skips_oversized_files(tmp_path: Path) -> None:
    (tmp_path / "small.py").write_text("a = 1", encoding="utf-8")
    (tmp_path / "giant.py").write_text("x" * 200, encoding="utf-8")

    cfg = CollectionConfig(max_file_bytes=50)
    result = collect_files(tmp_path, config=cfg)

    assert [f.relative_path for f in result.files] == ["small.py"]
    assert [(s.relative_path, s.reason) for s in result.skipped] == [
        ("giant.py", "file_too_large")
    ]


def test_skips_binary_and_non_utf8_files(tmp_path: Path) -> None:
    (tmp_path / "image.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    (tmp_path / "latin1.txt").write_bytes(b"caf\xe9")
    (tmp_path / "clean.py").write_text("ok = True\n", encoding="utf-8")

    result = collect_files(tmp_path)

    assert [f.relative_path for f in result.files] == ["clean.py"]
    skipped_map = {s.relative_path: s.reason for s in result.skipped}
    assert skipped_map["image.bin"] == "binary_file"
    assert skipped_map["latin1.txt"] == "non_utf8_file"


def test_enforces_max_files_limit(tmp_path: Path) -> None:
    for idx in range(5):
        (tmp_path / f"f{idx}.py").write_text(f"v = {idx}\n", encoding="utf-8")

    result = collect_files(tmp_path, config=CollectionConfig(max_files=2))
    assert len(result.files) == 2
    assert len(result.skipped) == 3
    assert all(s.reason == "max_files_limit" for s in result.skipped)


def test_skips_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    leak = repo / "leak.txt"
    leak.write_text("placeholder", encoding="utf-8")

    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "leak.txt":
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    result = collect_files(repo)
    assert [f.relative_path for f in result.files] == ["app.py"]
    assert [(s.relative_path, s.reason) for s in result.skipped] == [("leak.txt", "symlink")]


def test_blocks_path_traversal_outside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("host secret", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    escape = repo / "escape.py"
    escape.write_text("placeholder", encoding="utf-8")

    orig_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "escape.py":
            return orig_resolve(outside, strict=strict)
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    result = collect_files(repo)
    assert [f.relative_path for f in result.files] == ["app.py"]
    assert [(s.relative_path, s.reason) for s in result.skipped] == [
        ("escape.py", "path_traversal")
    ]


def test_single_file_and_missing_target(tmp_path: Path) -> None:
    target = tmp_path / "single.py"
    target.write_text("print(1)\n", encoding="utf-8")

    result = collect_files(target)
    assert [f.relative_path for f in result.files] == ["single.py"]

    with pytest.raises(FileNotFoundError):
        collect_files(tmp_path / "does_not_exist")


def test_rejects_invalid_collection_config() -> None:
    for kwargs in (
        {"max_file_bytes": 0},
        {"max_files": 0},
        {"max_total_bytes": -1},
        {"max_gitignore_bytes": 0},
    ):
        with pytest.raises(ValueError):
            CollectionConfig(**kwargs)


def test_ignores_oversized_gitignore(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("# " + ("x" * 200) + "\n*.py\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    result = collect_files(tmp_path, config=CollectionConfig(max_gitignore_bytes=50))
    paths = [f.relative_path for f in result.files]
    assert "app.py" in paths


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS junction test")
def test_skips_windows_directory_junction(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("SECRET = 'leak'\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    junction = repo / "linked_outside"
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"mklink /J unavailable in this environment: {proc.stderr}")

    result = collect_files(repo)
    assert [f.relative_path for f in result.files] == ["app.py"]
    assert all("secret.py" not in s.relative_path for s in result.skipped)


def test_skips_junction_when_is_junction_true(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not hasattr(Path, "is_junction"):
        pytest.skip("Path.is_junction requires Python 3.12+")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    junc_dir = repo / "junc_dir"
    junc_dir.mkdir()
    (junc_dir / "secret.py").write_text("SECRET = '123'\n", encoding="utf-8")

    orig_is_junction = Path.is_junction

    def fake_is_junction(self: Path) -> bool:
        if self.name == "junc_dir":
            return True
        return orig_is_junction(self)

    monkeypatch.setattr(Path, "is_junction", fake_is_junction)

    result = collect_files(repo)
    assert [f.relative_path for f in result.files] == ["app.py"]


def test_stops_traversal_after_max_files(tmp_path: Path) -> None:
    for idx in range(3):
        (tmp_path / f"root_{idx}.py").write_text(f"v = {idx}\n", encoding="utf-8")
    sub = tmp_path / "nested"
    sub.mkdir()
    (sub / "deep.py").write_text("deep = 1\n", encoding="utf-8")

    result = collect_files(tmp_path, config=CollectionConfig(max_files=2))
    assert len(result.files) == 2
    assert all("nested/" not in f.relative_path for f in result.files)
    assert all("nested/" not in s.relative_path for s in result.skipped)


def test_enforces_max_total_bytes_limit(tmp_path: Path) -> None:
    for idx in range(4):
        (tmp_path / f"f{idx}.py").write_text("a" * 40, encoding="utf-8")

    result = collect_files(tmp_path, config=CollectionConfig(max_total_bytes=90))
    assert sum(f.size_bytes for f in result.files) <= 90
    assert len(result.files) == 2
    assert any(s.reason == "max_total_bytes_limit" for s in result.skipped)

    single = tmp_path / "f0.py"
    single_res = collect_files(single, config=CollectionConfig(max_total_bytes=10))
    assert single_res.files == ()
    assert [(s.relative_path, s.reason) for s in single_res.skipped] == [
        ("f0.py", "max_total_bytes_limit")
    ]


def test_skips_binary_with_late_null_byte_and_preserves_utf8(tmp_path: Path) -> None:
    (tmp_path / "late_bin.dat").write_bytes((b"a" * 9000) + b"\x00" + b"tail")
    (tmp_path / "unicode.py").write_text("# café 🚀\nx = 'héllo'\n", encoding="utf-8")

    result = collect_files(tmp_path)
    assert [f.relative_path for f in result.files] == ["unicode.py"]
    assert [(s.relative_path, s.reason) for s in result.skipped] == [
        ("late_bin.dat", "binary_file")
    ]
