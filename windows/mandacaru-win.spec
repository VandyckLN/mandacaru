# -*- mode: python ; coding: utf-8 -*-
# Rodar a partir de windows/: pyinstaller mandacaru-win.spec --noconfirm
import os
import re

from PyInstaller.utils.hooks import collect_data_files
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

# A SignPath exige nome do produto e versão iguais em todo binário assinado
with open(os.path.join(SPECPATH, "..", "src", "mandacaru", "__init__.py"), encoding="utf-8") as f:
    VERSAO = re.search(r'__version__ = "(.+?)"', f.read()).group(1)
_num = (tuple(int(x) for x in re.findall(r"\d+", VERSAO)) + (0, 0, 0, 0))[:4]
VERSAO_INFO = VSVersionInfo(
    ffi=FixedFileInfo(filevers=_num, prodvers=_num),
    kids=[
        StringFileInfo([StringTable("040904B0", [
            StringStruct("CompanyName", "Vandyck Diniz"),
            StringStruct("FileDescription", "Mandacaru"),
            StringStruct("FileVersion", VERSAO),
            StringStruct("InternalName", "Mandacaru"),
            StringStruct("LegalCopyright", "© 2026 Vandyck Diniz. Licença GPL-3.0."),
            StringStruct("OriginalFilename", "Mandacaru.exe"),
            StringStruct("ProductName", "Mandacaru"),
            StringStruct("ProductVersion", VERSAO),
        ])]),
        VarFileInfo([VarStruct("Translation", [0x0409, 1200])]),
    ],
)

a = Analysis(
    ["src/mandacaru_win/entrada.py"],  # janela ou serviço MandacaruGuard (--guard-servico), sem Qt no serviço
    pathex=["src"],
    datas=collect_data_files("mandacaru") + collect_data_files("mandacaru_win"),  # regras YARA, modelos, ícone
    excludes=["psutil", "watchdog", "tkinter"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Mandacaru",
    console=False,
    icon="assets/mandacaru.ico",
    version=VERSAO_INFO,
)
coll = COLLECT(exe, a.binaries, a.datas, name="Mandacaru")
