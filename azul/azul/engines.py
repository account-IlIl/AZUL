"""Optional secondary engines: YARA (local rules) and ClamAV (external binary).

Both are strictly opt-in integrations with graceful degradation:
  * YARA needs the optional `yara-python` package (`pip install azul-av[engines]`).
  * ClamAV needs a `clamscan` binary on PATH (or --clamav-path).

Neither replaces IoC matching; their hits are labelled by kind
(yara_match / clamav_match) so users can tell evidence types apart.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
from pathlib import Path

try:
    import yara  # optional dependency (yara-python)
    YARA_AVAILABLE = True
except Exception:  # ImportError or libyara load failure
    yara = None
    YARA_AVAILABLE = False

CLAMAV_OUTPUT_RE = re.compile(r"^(.*): ([^\s:]+) FOUND$")


def default_rules_dirs(extra: list | None = None) -> list:
    """Where AZUL looks for .yar rule files, in priority order."""
    dirs = []
    if extra:
        dirs.extend(str(d) for d in extra)
    pkg_rules = Path(__file__).resolve().parent / "rules"  # shipped inside the package
    dirs.append(str(pkg_rules))
    dirs.append(str(Path(__file__).resolve().parent.parent / "rules"))  # repo-root layout (dev)
    dirs.append(str(Path.home() / ".azul" / "rules"))
    return dirs


def load_yara_rules(rules_dirs: list | None = None):
    """Compile all .yar/.yara files found. Returns (rules_or_None, file_count, errors)."""
    if not YARA_AVAILABLE:
        return None, 0, ["yara-python not installed (pip install 'azul-av[engines]')"]
    files = []
    for d in (rules_dirs or default_rules_dirs()):
        base = Path(d)
        if base.is_file() and base.suffix.lower() in (".yar", ".yara"):
            files.append(base)
        elif base.is_dir():
            files.extend(sorted(base.glob("*.yar")))
            files.extend(sorted(base.glob("*.yara")))
    if not files:
        return None, 0, [f"no .yar rule files found in: {', '.join(rules_dirs or default_rules_dirs())}"]
    errors = []
    rule_files = {}
    for f in files:
        # namespace per basename without extension (dots would break rule refs)
        ns = re.sub(r"[^A-Za-z0-9_]", "_", f.stem)
        rule_files[ns] = str(f)
    try:
        rules = yara.compile(filepaths=rule_files)
    except yara.Error as e:
        return None, len(files), [str(e)]
    return rules, len(files), errors


def yara_scan_file(rules, path: Path, max_bytes: int = 100 * 1024 * 1024) -> list:
    """Return [(rule_name, tags, meta_dict), ...] for one file (size-capped)."""
    if rules is None or not YARA_AVAILABLE:
        return []
    try:
        if path.stat().st_size > max_bytes:
            return []
    except OSError:
        return []
    try:
        matches = rules.match(filepath=str(path))
    except Exception:
        return []
    out = []
    for m in matches:
        meta = dict(m.meta or {})
        out.append((m.rule, list(m.tags or []), meta))
    return out


def clamav_binary(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() else None
    return shutil.which("clamscan")


def parse_clamscan_output(text: str) -> list:
    """Parse clamscan stdout into [(path, signature), ...] from FOUND lines."""
    out = []
    for line in (text or "").splitlines():
        m = CLAMAV_OUTPUT_RE.match(line.strip())
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def clamav_scan_paths(paths, binary: str, *, max_size_mb: int = 100,
                      cancel: threading.Event | None = None, timeout: float | None = None,
                      log_cb=None) -> list:
    """Run clamscan over paths. Returns [(path, signature), ...].

    Uses Popen so cancellation (GUI/CLI Ctrl+C) can terminate clamscan.
    """
    args = [binary, "--no-summary", "--infected", "--recursive",
            f"--max-filesize={max_size_mb}M", "--max-scansize=200M",
            "--detect-pua=yes"]
    args.extend(str(p) for p in paths)
    from .runtime import no_window_kwargs
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            **no_window_kwargs())
    try:
        while True:
            if cancel is not None and cancel.is_set():
                proc.terminate()
                break
            try:
                out, err = proc.communicate(timeout=2)
                break
            except subprocess.TimeoutExpired:
                if timeout is not None:
                    proc.kill()
                    out, err = proc.communicate()
                    if log_cb:
                        log_cb(f"clamscan timed out after {timeout}s")
                    break
                continue
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        raise
    if log_cb and (err or "").strip():
        # clamscan writes warnings (permission etc.) to stdout usually; keep for logs
        log_cb(f"clamscan stderr: {err.strip()[:300]}")
    return parse_clamscan_output(out)
