# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置：生成单文件 IPMorph.exe。

只读资源（web/、plugin_store/、runner.py）打进 exe；
运行数据默认写入 exe 同级的 data/ 目录。
"""

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=[],
    datas=[
        ("web", "web"),
        ("plugin_store", "plugin_store"),
        ("ipmorph/runner.py", "ipmorph"),
    ],
    hiddenimports=[],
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
    name="IPMorph",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
