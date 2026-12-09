# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve()
ENGINE = ROOT / "GoldScalperAI_BOT.py"

if not ENGINE.is_file():
    raise FileNotFoundError(
        "GoldScalperAI_BOT.py is missing. "
        "The compatible BOT engine must be downloaded before packaging."
    )

hiddenimports = [
    "MetaTrader5",
    "requests",
    "psutil",
    "pystray",
    "PIL",
    "PIL.Image",
    "PIL.ImageDraw",
]

for package in ("psutil", "pystray", "PIL", "requests"):
    hiddenimports += collect_submodules(package)

a = Analysis(
    ["GoldScalperAI_CONNECTOR.py"],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[(str(ENGINE), ".")],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="GoldScalperAI_CONNECTOR",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
)
