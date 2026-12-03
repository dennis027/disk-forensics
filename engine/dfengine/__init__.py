"""dfengine — read-only forensic processing engine.

This package has no Django dependency. Every public function either reads
evidence through a read-only handle or operates on bytes already extracted
from evidence. Nothing in this package writes to an evidence path.
"""

__version__ = "0.1.0"


def tool_versions() -> dict:
    """Versions of the underlying forensic libraries, recorded on every job."""
    import platform

    versions = {"dfengine": __version__, "python": platform.python_version()}
    try:
        import pytsk3

        versions["sleuthkit"] = pytsk3.TSK_VERSION_STR
        versions["pytsk3"] = getattr(pytsk3, "get_version", lambda: "unknown")()
    except Exception as exc:  # pragma: no cover - reported, not hidden
        versions["sleuthkit"] = f"unavailable: {exc}"
    try:
        import pyewf

        versions["libewf"] = pyewf.get_version()
    except Exception as exc:  # pragma: no cover
        versions["libewf"] = f"unavailable: {exc}"
    try:
        import yara

        versions["yara"] = yara.__version__
    except Exception as exc:  # pragma: no cover
        versions["yara"] = f"unavailable: {exc}"
    for mod in ("regipy", "Evtx", "pefile", "LnkParse3", "pypdf"):
        try:
            m = __import__(mod)
            versions[mod.lower()] = getattr(m, "__version__", "installed")
        except Exception:
            versions[mod.lower()] = "unavailable"
    return versions
