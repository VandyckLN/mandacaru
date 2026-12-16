"""Modo misto (Marco e): os únicos gatilhos que contêm sozinhos e o que a contenção faz.

Python puro (sem Qt). Toda ação passa pela fachada `Resposta` com `modo="automatica"`, então fica
registrada no incidente antes de agir e o painel mostra Desfazer no que é reversível.
"""
from __future__ import annotations

from collections.abc import Iterable

from mandacaru.analysis import AnalysisResult
from mandacaru.events import Alert, Severity
from mandacaru_win.incident import Acao

_AUTO = "automatica"


def gatilho_hash(res: AnalysisResult | None) -> bool:
    """Malware confirmado por reputação; se o CIRCL conhece o arquivo como legítimo, nunca dispara."""
    if res is None or res.verdict != "malicioso":
        return False
    circl = res.sources.get("circl")
    return not (circl is not None and circl.status == "achou")


def gatilho_yara(alertas: Iterable[Alert]) -> list[Alert]:
    """Regras YARA CRITICAL de família marcadas `auto_contain`; regras de técnica nunca entram."""
    return [a for a in alertas
            if a.rule.startswith("yara.") and a.severity >= Severity.CRITICAL
            and isinstance(a.evidence.get("family"), str) and a.evidence["family"].strip()
            and a.evidence.get("auto_contain") in (True, "true")]


def gatilho_pacote(achados_projeto: Iterable) -> bool:
    """Pacote malicioso (OSV `MAL-*`) nas dependências de um projeto."""
    return any(getattr(a, "regra", None) == "projeto.dep.malicioso" for a in achados_projeto)


def _encerrar_ligados(r) -> list[Acao]:
    acoes = []
    for p in r.detectar_processos():
        sha, recusa = r.sha_para_encerrar(p)
        if recusa is None:  # executável mudou ou ilegível: na dúvida, não encerra nada sozinho
            acoes.append(r.encerrar_processo(p.pid, p.exe, sha, modo=_AUTO))
    return acoes


def conter_arquivo(r, caminho: str, sha256: str, severidade: str, regras: list[str]) -> list[Acao]:
    """Encerra o que roda do arquivo, põe em quarentena; se não der, bloqueia a rede pelo Guard."""
    acoes = _encerrar_ligados(r)
    q = r.quarentenar(caminho, sha256, severidade, regras, modo=_AUTO)
    acoes.append(q)
    if q.resultado != "concluida" and r.guard_disponivel():
        acoes.append(r.bloquear_rede(caminho, modo=_AUTO))
    return acoes


def conter_projeto(r) -> list[Acao]:
    """Pacote malicioso: só encerra processos que rodam de dentro da pasta do projeto."""
    return _encerrar_ligados(r)


_FEITO = {"encerrar_processo": "processo encerrado", "quarentena_arquivo": "arquivo na quarentena",
          "bloquear_rede": "rede do programa bloqueada"}


def resumo_acoes(acoes: list[Acao]) -> str:
    """Uma frase para a bandeja: o que foi feito e se algo falhou."""
    if not acoes:
        return "Nenhum processo ligado estava rodando; veja os próximos passos no painel."
    feitos = list(dict.fromkeys(_FEITO[a.tipo] for a in acoes
                                if a.resultado in ("concluida", "parcial") and a.tipo in _FEITO))
    texto = (", ".join(feitos).capitalize() + ".") if feitos else "Nada pôde ser feito automaticamente."
    if any(a.resultado in ("falhou", "parcial") for a in acoes):
        texto += " Algumas ações falharam."
    return texto
