"""Safe file discovery with path-traversal, symlink, size, and binary guards.

This module is Security Boundary #1 of the scanner: it treats every target
repository as untrusted input and safely loads only bounded UTF-8 text files
within the target root.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        ".env",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        "node_modules",
        "dist",
        "build",
    }
)


@dataclass(frozen=True, slots=True)
class CollectionConfig:
    """Limits and filter rules controlling safe file ingestion."""

    max_file_bytes: int = 512 * 1024  # 512 KiB per file
    max_files: int = 2_000
    max_total_bytes: int = 32 * 1024 * 1024  # 32 MiB aggregate per scan
    max_gitignore_bytes: int = 64 * 1024  # 64 KiB per .gitignore
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS
    allowed_extensions: frozenset[str] | None = None
    respect_gitignore: bool = True

    def __post_init__(self) -> None:
        if self.max_file_bytes < 1:
            raise ValueError("max_file_bytes must be >= 1")
        if self.max_files < 1:
            raise ValueError("max_files must be >= 1")
        if self.max_total_bytes < 1:
            raise ValueError("max_total_bytes must be >= 1")
        if self.max_gitignore_bytes < 1:
            raise ValueError("max_gitignore_bytes must be >= 1")


@dataclass(frozen=True, slots=True)
class CollectedFile:
    """A validated text file ready for parsing and rule evaluation."""

    relative_path: str
    content: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class SkippedFile:
    """Record of a file excluded by an ingestion guard."""

    relative_path: str
    reason: str


@dataclass(frozen=True, slots=True)
class CollectionResult:
    """Output of safe file discovery across a scan target."""

    root: Path
    files: tuple[CollectedFile, ...] = field(default_factory=tuple)
    skipped: tuple[SkippedFile, ...] = field(default_factory=tuple)


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink or (on Python 3.12+ Windows) a directory junction."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(callable(is_junction) and is_junction())


def _load_gitignore_patterns(root: Path, max_bytes: int) -> list[str]:
    """Read bounded, non-empty, non-comment patterns from a root .gitignore file."""
    gitignore_path = root / ".gitignore"
    if not gitignore_path.is_file() or _is_reparse_or_symlink(gitignore_path):
        return []

    try:
        resolved = gitignore_path.resolve(strict=True)
    except OSError:
        return []

    if not resolved.is_relative_to(root):
        return []

    try:
        if resolved.stat().st_size > max_bytes:
            return []
        with resolved.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        return []

    if len(raw) > max_bytes:
        return []

    raw_lines = raw.decode("utf-8", errors="ignore").splitlines()

    patterns: list[str] = []
    for line in raw_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        patterns.append(stripped)
    return patterns


def _matches_gitignore(rel_posix: str, name: str, is_dir: bool, patterns: list[str]) -> bool:
    """Check whether a relative POSIX path matches basic .gitignore glob patterns."""
    for pattern in patterns:
        dir_only = pattern.endswith("/")
        cleaned = pattern.rstrip("/").lstrip("/")
        if not cleaned:
            continue
        if dir_only and not is_dir:
            continue
        if "/" in cleaned:
            if fnmatch.fnmatch(rel_posix, cleaned):
                return True
        elif fnmatch.fnmatch(name, cleaned):
            return True
    return False


def _inspect_and_read_file(
    file_path: Path,
    root: Path,
    rel_posix: str,
    config: CollectionConfig,
) -> CollectedFile | SkippedFile:
    """Apply symlink, containment, extension, size, binary, and UTF-8 guards to one file."""
    if _is_reparse_or_symlink(file_path):
        return SkippedFile(relative_path=rel_posix, reason="symlink")

    try:
        resolved = file_path.resolve(strict=True)
    except OSError:
        return SkippedFile(relative_path=rel_posix, reason="unresolvable_path")

    if not resolved.is_relative_to(root):
        return SkippedFile(relative_path=rel_posix, reason="path_traversal")

    if config.allowed_extensions is not None:
        if file_path.suffix.lower() not in config.allowed_extensions:
            return SkippedFile(relative_path=rel_posix, reason="extension_filtered")

    try:
        stat_size = resolved.stat().st_size
    except OSError:
        return SkippedFile(relative_path=rel_posix, reason="stat_error")

    if stat_size > config.max_file_bytes:
        return SkippedFile(relative_path=rel_posix, reason="file_too_large")

    # Read up to max_file_bytes + 1 so concurrent growth after stat() cannot bypass the limit.
    try:
        with resolved.open("rb") as handle:
            raw = handle.read(config.max_file_bytes + 1)
    except OSError:
        return SkippedFile(relative_path=rel_posix, reason="read_error")

    if len(raw) > config.max_file_bytes:
        return SkippedFile(relative_path=rel_posix, reason="file_too_large")

    if b"\x00" in raw:
        return SkippedFile(relative_path=rel_posix, reason="binary_file")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return SkippedFile(relative_path=rel_posix, reason="non_utf8_file")

    return CollectedFile(
        relative_path=rel_posix,
        content=text,
        size_bytes=len(raw),
    )


def collect_files(
    target: str | Path,
    config: CollectionConfig | None = None,
) -> CollectionResult:
    """Safely discover and read text files under ``target``.

    Args:
        target: A directory or single file path to scan.
        config: Optional limits and ignore rules. Defaults to ``CollectionConfig()``.

    Returns:
        A ``CollectionResult`` containing validated ``CollectedFile`` entries and
        audit records for any ``SkippedFile`` entries.

    Raises:
        FileNotFoundError: If ``target`` does not exist.
    """
    cfg = config or CollectionConfig()
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    # Handle single-file targets cleanly using their parent as the containment root.
    if target_path.is_file():
        if _is_reparse_or_symlink(target_path):
            return CollectionResult(
                root=target_path.parent.resolve(),
                skipped=(SkippedFile(relative_path=target_path.name, reason="symlink"),),
            )
        root = target_path.parent.resolve(strict=True)
        outcome = _inspect_and_read_file(target_path, root, target_path.name, cfg)
        if isinstance(outcome, SkippedFile):
            return CollectionResult(root=root, skipped=(outcome,))
        if outcome.size_bytes > cfg.max_total_bytes:
            skipped_item = SkippedFile(
                relative_path=target_path.name,
                reason="max_total_bytes_limit",
            )
            return CollectionResult(root=root, skipped=(skipped_item,))
        return CollectionResult(root=root, files=(outcome,))

    root = target_path.resolve(strict=True)
    gitignore_patterns = (
        _load_gitignore_patterns(root, cfg.max_gitignore_bytes)
        if cfg.respect_gitignore
        else []
    )

    collected: list[CollectedFile] = []
    skipped: list[SkippedFile] = []
    total_bytes = 0
    max_skipped_records = max(cfg.max_files * 2, 1_000)
    stop_walk = False

    for dirpath_str, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_dir = Path(dirpath_str)

        # Prune ignored, symlinked, junction, or gitignored directories in-place.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_path = current_dir / dirname
            rel_dir = dir_path.relative_to(root).as_posix()
            if dirname in cfg.ignored_dirs or _is_reparse_or_symlink(dir_path):
                continue
            if _matches_gitignore(rel_dir, dirname, is_dir=True, patterns=gitignore_patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            rel_posix = file_path.relative_to(root).as_posix()

            if _matches_gitignore(rel_posix, filename, is_dir=False, patterns=gitignore_patterns):
                if len(skipped) < max_skipped_records:
                    skipped.append(SkippedFile(relative_path=rel_posix, reason="gitignored"))
                continue

            if len(collected) >= cfg.max_files:
                if len(skipped) < max_skipped_records:
                    skipped.append(SkippedFile(relative_path=rel_posix, reason="max_files_limit"))
                dirnames[:] = []
                stop_walk = True
                if len(skipped) >= max_skipped_records:
                    break
                continue

            outcome = _inspect_and_read_file(file_path, root, rel_posix, cfg)
            if isinstance(outcome, SkippedFile):
                if len(skipped) < max_skipped_records:
                    skipped.append(outcome)
            elif total_bytes + outcome.size_bytes > cfg.max_total_bytes:
                if len(skipped) < max_skipped_records:
                    skipped.append(
                        SkippedFile(relative_path=rel_posix, reason="max_total_bytes_limit")
                    )
                if total_bytes >= cfg.max_total_bytes:
                    dirnames[:] = []
                    stop_walk = True
                    break
            else:
                collected.append(outcome)
                total_bytes += outcome.size_bytes

        if stop_walk:
            break

    return CollectionResult(
        root=root,
        files=tuple(collected),
        skipped=tuple(skipped),
    )
