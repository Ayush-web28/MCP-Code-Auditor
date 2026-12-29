"""Shared filesystem utilities for Python source discovery."""

from pathlib import Path

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        "build",
        "dist",
    }
)


def iter_python_files(target: Path) -> list[Path]:
    """Return sorted Python files under target, skipping virtualenvs and build artifacts."""
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    if target.is_file():
        return [target] if target.suffix == ".py" else []

    files: list[Path] = []
    for path in target.rglob("*.py"):
        if any(part in IGNORED_DIRS for part in path.relative_to(target).parts):
            continue
        if path.is_file():
            files.append(path)
    return sorted(files)
