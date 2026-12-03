"""Path containment helpers. Paths that come from evidence or users are never
joined onto host paths without passing through these functions."""

from pathlib import Path


class UnsafePath(ValueError):
    pass


def contained(root: Path, relative: str) -> Path:
    """Resolve `relative` under `root`, refusing anything that escapes it."""
    if not relative or "\x00" in relative:
        raise UnsafePath("empty or NUL-containing path")
    root = root.resolve()
    target = (root / relative).resolve()
    if target != root and root not in target.parents:
        raise UnsafePath(f"path escapes {root}")
    return target
