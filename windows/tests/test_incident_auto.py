"""Modo misto (Marco e): só os 3 gatilhos de certeza alta agem sozinhos, sempre pela fachada Resposta."""
import pytest
from mandacaru_win.incident import Acao
from mandacaru_win.incident_auto import (
    conter_arquivo,
    conter_projeto,
    gatilho_hash,
    gatilho_pacote,
    gatilho_yara,
)
from mandacaru_win.incident_proc import ProcessoInfo

from mandacaru.analysis import AnalysisResult, SourceResult
from mandacaru.events import Alert, Severity

EXE = r"C:\Users\ana\AppData\Roaming\upd\svc.exe"
SHA = "a" * 64


def _res(verdict, circl="nao_achou", cymru="achou"):
    fontes = {"cymru": SourceResult(cymru), "circl": SourceResult(circl),
              "malwarebazaar": SourceResult("desligada"), "virustotal": SourceResult("desligada")}
    return AnalysisResult("x", verdict, fontes, "")


@pytest.mark.parametrize("res, esperado", [
    (_res("malicioso"), True),
    (_res("malicioso", circl="achou"), False),        # trava CIRCL: legítimo conhecido nunca dispara
    (_res("desconhecido", cymru="nao_achou"), False),
    (_res("legitimo_conhecido", circl="achou", cymru="nao_achou"), False),
    (None, False),
])
def test_gatilho_hash(res, esperado):
    assert gatilho_hash(res) is esperado


def _yara(sev=Severity.CRITICAL, rule="yara.Familia_X", **ev):
    return Alert(rule, sev, "s", evidence=ev)


@pytest.mark.parametrize("alerta, esperado", [
    (_yara(family="Lumma", auto_contain=True), True),
    (_yara(family="Lumma", auto_contain="true"), True),
    (_yara(family="Lumma", auto_contain=False), False),
    (_yara(auto_contain=True), False),                                  # sem família = regra de técnica
    (_yara(family="", auto_contain=True), False),
    (_yara(sev=Severity.HIGH, family="Lumma", auto_contain=True), False),
    (_yara(rule="heur.obfuscated_script", family="Lumma", auto_contain=True), False),
    (_yara(rule="yara.Reverse_Shell_Patterns"), False),
])
def test_gatilho_yara(alerta, esperado):
    assert bool(gatilho_yara([alerta])) is esperado


def test_gatilho_pacote():
    class A:
        def __init__(self, regra):
            self.regra = regra
    assert gatilho_pacote([A("projeto.dep.vulneravel"), A("projeto.dep.malicioso")])
    assert not gatilho_pacote([A("projeto.dep.vulneravel"), A("projeto.agente.injecao")])


class RespostaEspia:
    """Registra a ordem das chamadas; cada ação devolve uma Acao com o resultado configurado."""

    def __init__(self, procs=(), sha_proc=SHA, quarentena="concluida", guard=False):
        self.procs, self.sha_proc, self.res_quar, self.guard = list(procs), sha_proc, quarentena, guard
        self.chamadas = []

    def _acao(self, tipo, resultado, modo):
        return Acao(tipo, "conter", modo, resultado, "", {}, "")

    def detectar_processos(self):
        return self.procs

    def sha_para_encerrar(self, p):
        return (self.sha_proc, None) if self.sha_proc else (None, "mudou")

    def encerrar_processo(self, pid, exe, sha, *, modo):
        self.chamadas.append(("encerrar", pid, sha, modo))
        return self._acao("encerrar_processo", "concluida", modo)

    def quarentenar(self, caminho, sha, sev, regras, *, modo):
        self.chamadas.append(("quarentena", caminho, sha, modo))
        return self._acao("quarentena_arquivo", self.res_quar, modo)

    def guard_disponivel(self):
        return self.guard

    def bloquear_rede(self, exe, *, modo):
        self.chamadas.append(("rede", exe, modo))
        return self._acao("bloquear_rede", "concluida", modo)


P = ProcessoInfo(100, 1, EXE, 10.0)


def test_conter_arquivo_encerra_e_depois_quarentena():
    r = RespostaEspia(procs=[P])
    acoes = conter_arquivo(r, EXE, SHA, "CRITICAL", ["yara.Familia_X"])
    assert r.chamadas == [("encerrar", 100, SHA, "automatica"), ("quarentena", EXE, SHA, "automatica")]
    assert [a.tipo for a in acoes] == ["encerrar_processo", "quarentena_arquivo"]


def test_conter_arquivo_nao_encerra_processo_que_mudou():
    r = RespostaEspia(procs=[P], sha_proc=None)
    conter_arquivo(r, EXE, SHA, "CRITICAL", [])
    assert [c[0] for c in r.chamadas] == ["quarentena"]


def test_quarentena_falhou_bloqueia_rede_com_guard():
    r = RespostaEspia(quarentena="falhou", guard=True)
    conter_arquivo(r, EXE, SHA, "CRITICAL", [])
    assert r.chamadas[-1] == ("rede", EXE, "automatica")


def test_quarentena_falhou_sem_guard_nao_tenta_rede():
    r = RespostaEspia(quarentena="falhou", guard=False)
    conter_arquivo(r, EXE, SHA, "CRITICAL", [])
    assert [c[0] for c in r.chamadas] == ["quarentena"]


def test_conter_projeto_so_encerra_processos():
    r = RespostaEspia(procs=[P, ProcessoInfo(200, 1, r"C:\Users\ana\proj\node_modules\x\bin.exe", 5.0)])
    acoes = conter_projeto(r)
    assert [c[:2] for c in r.chamadas] == [("encerrar", 100), ("encerrar", 200)]
    assert all(c[-1] == "automatica" for c in r.chamadas) and len(acoes) == 2


def test_resumo_acoes():
    from mandacaru_win.incident_auto import resumo_acoes
    ok = lambda t, r="concluida": Acao(t, "conter", "automatica", r, "", {}, "")  # noqa: E731
    assert resumo_acoes([]).startswith("Nenhum processo")
    assert resumo_acoes([ok("encerrar_processo"), ok("quarentena_arquivo")]) == \
        "Processo encerrado, arquivo na quarentena."
    assert resumo_acoes([ok("quarentena_arquivo", "falhou")]) == \
        "Nada pôde ser feito automaticamente. Algumas ações falharam."
