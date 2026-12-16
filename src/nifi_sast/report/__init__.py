"""Report formats."""

from pathlib import Path


def relative_to_base(path: Path, base: Path) -> str | None:
    """``path`` relative to ``base`` in POSIX form, or ``None`` when it is outside ``base``."""
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return None


def display_path(path: Path, base: Path) -> str:
    """``path`` relative to ``base`` when it is inside it, otherwise absolute."""
    return relative_to_base(path, base) or str(path.resolve())
