# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for building standalone one-file Windows executable."""

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(globals().get("SPECPATH", Path.cwd())).resolve()

datas = [
    (str(ROOT / "rules"), "rules"),
    (str(ROOT / "presets"), "presets"),
    (str(ROOT / "schemas"), "schemas"),
    *collect_data_files("customtkinter"),
    *collect_data_files("jsonschema_specifications"),
    *collect_data_files("jsonschema"),
]

assets_dir = ROOT / "assets"
if assets_dir.is_dir():
    datas.append((str(assets_dir), "assets"))

icon_file = assets_dir / "icon.ico"

hiddenimports = [
    *collect_submodules("pywinguard"),
    "customtkinter",
    "darkdetect",
    "jsonschema",
    "psutil",
    "requests",
    "tkinter",
]

a = Analysis(
    [str(ROOT / "src" / "pywinguard" / "main.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PyWinGuard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon_file) if icon_file.is_file() else None,
)
