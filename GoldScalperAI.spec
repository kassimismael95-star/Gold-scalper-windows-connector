# -*- mode: python ; coding: utf-8 -*-
"""Gold Scalper AI Connector PyInstaller onedir build.

The Inno Setup installer consumes dist/GoldScalperAI_Connector/ recursively.
Keep this spec aligned with that directory layout and the GitHub Actions build.
"""

from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve()
ENGINE = ROOT / "GoldScalperAI_BOT.py"
ICON = ROOT / "GoldScalperAI.ico"

if not ENGINE.is_file():
    raise FileNotFoundError(
        "GoldScalperAI_BOT.py is missing. "
        "The compatible BOT engine must be placed beside connector.py before packaging."
    )
if not ICON.is_file():
    raise FileNotFoundError("GoldScalperAI.ico is missing from the connector source directory.")

hiddenimports = [
    "MetaTrader5",
    "requests",
    "urllib3",
    "certifi",
    "charset_normalizer",
    "idna",
    "cryptography",
    "cryptography.fernet",
    "psutil",
    "pystray",
    "PIL",
    "PIL.Image",
    "PIL.ImageDraw",
]

for package in ("MetaTrader5", "requests", "urllib3", "certifi", "charset_normalizer",
                "idna", "cryptography", "psutil", "pystray", "PIL"):
    hiddenimports += collect_submodules(package)

# Deduplicate while preserving deterministic order.
hiddenimports = list(dict.fromkeys(hiddenimports))

a = Analysis(
    [str(ROOT / "connector.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[(str(ENGINE), "."), (str(ICON), ".")],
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
    [],
    exclude_binaries=True,
    name="GoldScalperAI_Connector",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=str(ICON),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="GoldScalperAI_Connector",
)
