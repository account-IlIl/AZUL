# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file build for AZUL.exe (GUI by default, CLI when invoked
with arguments). Build from repo root:  pyinstaller packaging/azul.spec --noconfirm
"""
import os

from PyInstaller.utils.hooks import collect_all

ROOT = os.path.dirname(SPECPATH)  # repo root (this spec lives in packaging/)

datas = [
    (os.path.join(ROOT, "azul", "rules"), "azul/rules"),
    (os.path.join(ROOT, "icon.png"), "."),  # branding logo -> _MEIPASS/icon.png
]
binaries = []
hiddenimports = [
    "azul", "azul.cli", "azul.ui", "azul.tray", "azul.service", "azul.daemon",
    "azul.watcher", "azul.peimports", "azul.fuzzy", "azul.engines",
    "psutil", "tkinter", "_tkinter", "pefile", "pystray", "PIL", "yara",
]

for pkg in ("certifi", "pystray", "PIL", "yara", "pefile"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception as e:
        print(f"collect_all({pkg}) skipped: {e}")

try:
    d, b, h = collect_all("win32")
    datas += d
    binaries += b
    hiddenimports += h
except Exception:
    pass  # pywin32 optional (service mode); absent on non-Windows builds

a = Analysis(
    [os.path.join(SPECPATH, "azul_entry.py")],
    pathex=[ROOT],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["matplotlib", "numpy", "pandas", "IPython", "jupyter", "notebook"],
    noarchive=False,
)
pyz = PYZ(a.pure)

common = dict(
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=os.path.join(SPECPATH, "azul.ico"),
    version=os.path.join(SPECPATH, "version_info.txt"),
)

# GUI-first binary: windowed bootloader (never shows a console window).
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="AZUL",
    console=False,
    **common,
)

# Console binary for terminal/daemon/service use (reliable stdio inheritance):
#   AZUL-CLI.exe scan|monitor|daemon|service|tray ...
exe_cli = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="AZUL-CLI",
    console=True,
    **common,
)
