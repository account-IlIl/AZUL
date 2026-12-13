"""Fuzzy-hash helpers: TLSH (optional lib) + imphash scoring policy.

TLSH computation needs the native `tlsh` binding. Its PyPI wheel is empty
on some platforms (notably Windows without build tools), so everything
here degrades cleanly: compute_tlsh() returns None and deep-check simply
uses exact-hash + imphash paths. When the lib IS available (typical
Linux/macOS), local TLSH distances refine fuzzy confidence.
"""
from __future__ import annotations

from pathlib import Path

from .peimports import compute_imphash, is_pe_bytes

try:
    import tlsh as _tlsh_lib
    TLSH_AVAILABLE = True
except Exception:
    _tlsh_lib = None
    TLSH_AVAILABLE = False


def compute_tlsh(path, max_bytes: int = 64 * 1024 * 1024) -> str | None:
    if not TLSH_AVAILABLE:
        return None
    try:
        p = Path(path)
        if p.stat().st_size > max_bytes:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    try:
        # API differs across bindings (4.x: Tlsh().update().hexdigest;
        # some expose tlsh.hash(data)). Try the common shapes defensively.
        h = _tlsh_lib.Tlsh()
        h.update(data)
        return h.hexdigest()
    except Exception:
        pass
    try:
        return _tlsh_lib.hash(data)
    except Exception:
        return None


def tlsh_distance(a: str | None, b: str | None) -> int | None:
    if not (TLSH_AVAILABLE and a and b):
        return None
    try:
        return int(_tlsh_lib.Tlsh(a).total_distance(_tlsh_lib.Tlsh(b)))
    except Exception:
        pass
    try:
        return int(_tlsh_lib.distance(a, b))
    except Exception:
        return None


def tlsh_confidence(distance: int | None) -> int | None:
    """Map a TLSH distance to 0-100 confidence. None distance (server-side
    association only) → moderate 60. Returns None if too dissimilar to flag."""
    if distance is None:
        return 60
    if distance <= 10:
        return 85
    if distance <= 30:
        return 70
    if distance <= 60:
        return 55
    return None


def is_pe_file(path) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
        return is_pe_bytes(head)
    except OSError:
        return False
