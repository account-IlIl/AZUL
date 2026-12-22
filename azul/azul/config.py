"""API-key / settings resolution for AZUL.

The Auth-Key is a secret. Resolution order (first hit wins):
  1. explicit argument (CLI --api-key / GUI field)
  2. environment: ABUSECH_API_KEY, then AZUL_API_KEY
  3. .env file in the current directory or the data directory
  4. <data_dir>/config.json — DPAPI-encrypted on Windows
     ({"api_key_dpapi": "<base64>"}), plaintext legacy fallback elsewhere

Saved keys are never logged in full and never written into reports.
On Windows, save_api_key() encrypts with DPAPI (user-scope, static
entropy) and only removes any legacy plaintext after verifying the
encrypted blob decrypts back to the same key. forget_api_key() removes
both forms. Non-Windows keeps the previous plaintext JSON behavior
(0600 best-effort on POSIX).
"""
from __future__ import annotations

import base64
import json
import os
import stat
import sys
from pathlib import Path

_DPAPI_ENTROPY = b"AZUL-api-key-v1"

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


def _dpapi_crypt(data: bytes, *, encrypt: bool) -> bytes:
    """One DPAPI operation (Windows only). Raises OSError on failure."""
    import ctypes
    import ctypes.wintypes as wt

    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.restype = wt.BOOL
    crypt32.CryptProtectData.argtypes = [ctypes.POINTER(_BLOB), ctypes.c_wchar_p,
                                         ctypes.POINTER(_BLOB), ctypes.c_void_p,
                                         ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_BLOB)]
    crypt32.CryptUnprotectData.restype = wt.BOOL
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(_BLOB), ctypes.c_void_p,
                                           ctypes.POINTER(_BLOB), ctypes.c_void_p,
                                           ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_BLOB)]
    in_buf = ctypes.create_string_buffer(data, len(data))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _BLOB(len(data), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_ubyte)))
    ent_blob = _BLOB(len(_DPAPI_ENTROPY), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = _BLOB()
    fn = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(in_blob), None, ctypes.byref(ent_blob), None, None, 1,
            ctypes.byref(out_blob))  # flags=1: CRYPTPROTECT_UI_FORBIDDEN
    if not ok:
        raise OSError(ctypes.get_last_error(), "DPAPI operation failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _load_config_file(cfg_path: Path) -> dict:
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_config_file(cfg_path: Path, cfg: dict) -> Path:
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    try:
        cfg_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass  # Windows: ACLs apply; directory perms are the user's responsibility
    return cfg_path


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
    cfg = _load_config_file(cfg_path)
    blob = cfg.get("api_key_dpapi")
    if blob and sys.platform.startswith("win"):
        try:
            plain = _dpapi_crypt(base64.b64decode(str(blob)), encrypt=False)
            key = plain.decode("utf-8").strip()
            if key:
                return key
        except Exception:
            pass  # fall through to legacy plaintext if present
    key = cfg.get("api_key") or cfg.get("ABUSECH_API_KEY")
    if key:
        return str(key).strip()
    return ""


def save_api_key(key: str, data_dir: Path | None = None) -> Path:
    """Persist the key to <data_dir>/config.json.

    Windows: DPAPI-encrypted (api_key_dpapi, base64). Legacy plaintext is
    removed only after the encrypted blob verifies by decrypting back to
    the same key; if DPAPI is unavailable the plaintext form is kept as a
    fallback. POSIX: plaintext with best-effort 0600.
    """
    key = key.strip()
    data_dir = data_dir or default_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = data_dir / "config.json"
    cfg = _load_config_file(cfg_path)
    if sys.platform.startswith("win") and key:
        try:
            encoded = base64.b64encode(_dpapi_crypt(key.encode("utf-8"), encrypt=True)).decode()
            if _dpapi_crypt(base64.b64decode(encoded), encrypt=False).decode("utf-8") == key:
                cfg.pop("api_key", None)
                cfg.pop("ABUSECH_API_KEY", None)
                cfg["api_key_dpapi"] = encoded
                return _write_config_file(cfg_path, cfg)
        except Exception:
            pass  # fall back to plaintext below
    cfg.pop("api_key_dpapi", None)
    cfg["api_key"] = key
    return _write_config_file(cfg_path, cfg)


def forget_api_key(data_dir: Path | None = None) -> bool:
    """Remove any saved key (DPAPI blob and/or legacy plaintext). True if one existed."""
    data_dir = data_dir or default_data_dir()
    cfg_path = data_dir / "config.json"
    cfg = _load_config_file(cfg_path)
    existed = any(cfg.get(k) for k in ("api_key", "api_key_dpapi", "ABUSECH_API_KEY"))
    if not existed:
        return False
    for k in ("api_key", "api_key_dpapi", "ABUSECH_API_KEY"):
        cfg.pop(k, None)
    _write_config_file(cfg_path, cfg)
    return True


def db_path(data_dir: Path | None = None) -> Path:
    return (data_dir or default_data_dir()) / "azul.db"


def reports_dir(data_dir: Path | None = None) -> Path:
    """Default report export location: <data-dir>/reports (i.e. ~/.azul/reports),
    independent of the current working directory the app was launched from."""
    return (data_dir or default_data_dir()) / "reports"
