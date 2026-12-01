# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path
import ssl

# Some Windows runtimes supplement ssl.py with certificate-distrust policy
# data loaded relative to the module. Preserve that policy in the frozen app.
tls_policy_data = [(str(p), '.') for p in Path(ssl.__file__).parent.glob("*-rejected-cas.pem")
                   if p.is_file()]

a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=[('provider.ps1', '.'), ('local_trust.cs', '.'), ('signer.vbs', '.'), ('shortcut.ps1', '.'), ('pdf-ukep.ico', '.')] + tls_policy_data,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['numpy'],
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
    name='PDF-UKep',
    icon='pdf-ukep.ico',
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
)
