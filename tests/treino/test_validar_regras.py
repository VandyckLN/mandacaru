"""Validador das regras de familia: conta acertos por familia e falha se um legitimo for pego."""
import hashlib

import pytest

pytest.importorskip("pyzipper")
from helpers import zip_aes

from tools.treino.corpus import Corpus, Entry
from tools.treino.validar_regras import main, validar

# cabecalho ELF vazio + textos de comando do Gafgyt: so bytes inofensivos
GAFGYT = b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"LOLNOGTFO\x00KILLATTK\x00"


def _add(c, data, label, family="Gafgyt"):
    sha = hashlib.sha256(data).hexdigest()
    e = Entry(sha, label, "teste", family, "2026-12-01", "r", "malicioso" if label else "geral")
    assert c.add_zip(e, zip_aes(sha, data)) if label else c.add_bytes(e, data)


def test_conta_por_familia_e_passa_sem_legitimo(tmp_path, capsys):
    c = Corpus(tmp_path / "c")
    _add(c, GAFGYT, 1)
    _add(c, b"\x7fELF" + b"\x00" * 60, 0, family="")
    res = validar(c)
    r = res["regras"]["Gafgyt_Comandos_CnC"]
    assert r["familias"]["Gafgyt"] == 1 and r["legitimos"] == [] and r["auto"] is True
    assert res["regras"]["Mirai_Tabela_Credenciais"]["familias"] == {}   # regra sem acerto tambem aparece
    assert main(["--corpus", str(tmp_path / "c")]) == 0


def test_falha_se_regra_auto_acerta_legitimo(tmp_path, capsys):
    c = Corpus(tmp_path / "c")
    _add(c, GAFGYT, 0, family="")
    assert main(["--corpus", str(tmp_path / "c")]) == 1
    assert "FALHOU" in capsys.readouterr().err
