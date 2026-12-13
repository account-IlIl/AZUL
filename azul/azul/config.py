"""API-key / settings resolution for AZUL.

The Auth-Key is a secret. Resolution order (first hit wins):
  1. explicit argument (CLI --api-key / GUI field)
  2. environment: ABUSECH_API_KEY, then AZUL_API_KEY
  3. .env file in the current directory or the data directory
  4. <data_dir>/config.json  ({"api_key": "..."})

The key is never logged in full and is never written into reports.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

ENV_VARS = ("ABUSECH_API_KEY", "AZUL_API_KEY")


def default_data_dir() -> Path:
    env = os.environ.get("AZUL_DATA_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".azul"


def mask_key(key: str) -> str:
    if not key:
        return "(not set)"
    if len(key) <= 8:
        return "****"
    return f"{key[:4]}...{key[-4:]} (len {len(key)})"


def _read_dotenv(path: Path) -> dict:
    out = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def resolve_api_key(explicit: str | None = None, data_dir: Path | None = None) -> str:
    if explicit:
        return explicit.strip()
    for var in ENV_VARS:
        val = os.environ.get(var)
        if val:
            return val.strip()
    data_dir = data_dir or default_data_dir()
    for env_path in (Path.cwd() / ".env", data_dir / ".env"):
        vals = _read_dotenv(env_path)
        for var in ENV_VARS:
            if vals.get(var):
                return vals[var].strip()
    cfg_path = data_dir / "config.json"
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        key = cfg.get("api_key") or cfg.get("ABUSECH_API_KEY")
        if key:
            return str(key).strip()
    except (OSError, ValueError):
        pass
    return ""


def save_api_key(key: str, data_dir: Path | None = None) -> Path:
    """Persist the key to <data_dir>/config.json (best-effort 0600 on POSIX)."""
    data_dir = data_dir or default_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = data_dir / "config.json"
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(cfg, dict):
            cfg = {}
    except (OSError, ValueError):
        cfg = {}
    cfg["api_key"] = key.strip()
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    try:
        cfg_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass  # Windows: ACLs apply; directory perms are the user's responsibility
    return cfg_path


def db_path(data_dir: Path | None = None) -> Path:
    return (data_dir or default_data_dir()) / "azul.db"


def reports_dir(data_dir: Path | None = None) -> Path:
    """Default report export location: <data-dir>/reports (i.e. ~/.azul/reports),
    independent of the current working directory the app was launched from."""
    return (data_dir or default_data_dir()) / "reports"
