"""Servidor MCP por stdio: o cliente de IA (Claude, Gemini CLI, Codex...) roda `mandacaru ia mcp` como processo filho.

Sem porta aberta: so quem iniciou o processo fala com ele. Todas as ferramentas so leem; nada isola, restaura
ou apaga. stdout e so do protocolo (JSON-RPC 2.0, uma mensagem por linha); avisos vao para stderr.
"""
from __future__ import annotations

import itertools
import json
import os
import re
import time
from collections.abc import Callable
from typing import TextIO

from .. import __version__
from ..detectors.static import StaticScanner
from ..events import Severity
from ..quarantine import Quarantine
from .alertas import publico, ultimos

PROTOCOLOS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_ALERTAS = 200
# o servidor atende uma mensagem por vez: varrer / ou C:\ sem prazo o travaria
MAX_SEGUNDOS = 60

FERRAMENTAS = [
    {"name": "alertas",
     "description": "Ultimos alertas do monitor do Mandacaru (regra, severidade, resumo, MITRE), do mais antigo ao "
                    "mais recente.",
     "inputSchema": {"type": "object", "properties": {
         "n": {"type": "integer", "minimum": 1, "maximum": MAX_ALERTAS, "default": 50},
         "severidade_minima": {"type": "string", "enum": [s.name for s in Severity], "default": "LOW"}}}},
    {"name": "quarentena",
     "description": "Arquivos isolados na quarentena do Mandacaru, do mais recente ao mais antigo: hash, regra, "
                    "severidade, estado e veredito da analise de reputacao, se houver.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "varrer",
     "description": "Varre um arquivo ou pasta com as regras do Mandacaru (YARA, heuristicas e classificador). So "
                    f"le: nao isola nem grava nada. Devolve no maximo {MAX_ALERTAS} alertas e para em "
                    f"{MAX_SEGUNDOS} s.",
     "inputSchema": {"type": "object", "properties": {"caminho": {"type": "string"}}, "required": ["caminho"]}},
]

# sem arquivo pode ser config sem a chave ou config que este usuario nao le (0640 root): nunca um "tudo limpo"
SEM_ARQUIVO_DE_ALERTAS = ("arquivo de alertas desconhecido: defina [alerts] json no config.toml, ou de a este usuario "
                          "permissao de ler o config (grupo mandacaru) ou use --config")

_ID_RE = re.compile(r"[0-9a-f]{32}")
_CAMPOS_CASO = ("id", "sha256", "size", "rule", "severity", "summary", "state", "quarantined_at")


class QuarentenaWindows:
    """Quarentena do app Windows: `<id>.json` + `<id>.bin`, no formato de windows/src/mandacaru_win/quarantine.py.

    O nucleo nao importa o mandacaru_win (depende de PySide6 e nao existe no Linux): le os JSON direto, com a
    mesma validacao de `Quarantine.items()` do app, para o modelo ver a mesma lista que a janela mostra.
    """

    def __init__(self, root: str | os.PathLike):
        self.root = os.fspath(root)

    def casos(self) -> list[dict]:
        out = []
        for nome in os.listdir(self.root):
            qid, ext = os.path.splitext(nome)
            if ext != ".json" or not _ID_RE.fullmatch(qid):
                continue
            try:
                with open(os.path.join(self.root, nome), encoding="utf-8") as fh:
                    m = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(m, dict) or not all(isinstance(m.get(k), str)
                                                  for k in ("caminho_original", "sha256", "data")):
                continue
            regras = m.get("regras")
            if not (isinstance(regras, list) and all(isinstance(r, str) for r in regras)):
                regras = []
            sev = m.get("severidade")
            # caminho_original fica de fora: traz o nome de usuario
            out.append({"id": qid, "sha256": m["sha256"], "rule": ", ".join(regras),
                        "severity": sev if isinstance(sev, str) else "", "state": "isolado",
                        "quarantined_at": m["data"]})
        return sorted(out, key=lambda d: d["quarantined_at"], reverse=True)


class _ArgInvalido(ValueError):
    pass


class _ParamsInvalidos(ValueError):
    pass


class _MetodoDesconhecido(LookupError):
    pass


def _alertas(args: dict, alertas_path: str | None, **_) -> dict:
    n = args.get("n", 50)
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_ALERTAS:
        raise _ArgInvalido(f"n deve ser um inteiro de 1 a {MAX_ALERTAS}")
    sev = args.get("severidade_minima", "LOW")
    if not isinstance(sev, str) or sev.upper() not in Severity.__members__:
        raise _ArgInvalido(f"severidade_minima deve ser uma de {', '.join(Severity.__members__)}")
    if not alertas_path:
        return {"alertas": [], "aviso": SEM_ARQUIVO_DE_ALERTAS}
    try:
        return {"alertas": ultimos(alertas_path, n, Severity[sev.upper()])}
    except FileNotFoundError:
        return {"alertas": [], "aviso": f"{alertas_path} ainda nao existe: o monitor nao gravou alertas"}


def _quarentena(args: dict, quarentena: Quarantine | QuarentenaWindows, **_) -> dict:
    # Quarantine.list() devolve [] sem pasta ou sem permissao: avisar, para nao parecer quarentena vazia
    if not os.path.isdir(quarentena.root):
        return {"casos": [], "aviso": f"pasta da quarentena nao existe: {quarentena.root}"}
    if not os.access(quarentena.root, os.R_OK | os.X_OK):
        return {"casos": [], "aviso": f"sem permissao para ler {quarentena.root}: entre no grupo mandacaru"}
    if isinstance(quarentena, QuarentenaWindows):
        return {"casos": quarentena.casos()}
    casos = []
    for c in reversed(quarentena.list()):  # mais recente primeiro, como a janela do app
        # original_path, uid e gid ficam de fora: trazem nome de usuario e dados da conta
        d = {k: getattr(c, k) for k in _CAMPOS_CASO}
        if isinstance(c.analysis, dict) and c.analysis.get("verdict"):
            d["veredito"] = c.analysis["verdict"]
        casos.append(d)
    return {"casos": casos}


def _varrer(args: dict, scanner: Callable[[], StaticScanner], **_) -> dict:
    caminho = args.get("caminho")
    if not isinstance(caminho, str) or not caminho:
        raise _ArgInvalido("caminho deve ser um texto")
    if not os.path.exists(caminho):
        raise _ArgInvalido(f"caminho nao encontrado: {caminho}")
    limite = time.monotonic() + MAX_SEGUNDOS
    estourou: list[bool] = []

    def parar() -> bool:
        if time.monotonic() > limite:
            estourou.append(True)
            return True
        return False

    achados = list(itertools.islice(scanner().scan_tree(caminho, parar=parar), MAX_ALERTAS + 1))
    r = {"alertas": [publico(a) for a in achados[:MAX_ALERTAS]],
         "truncado": len(achados) > MAX_ALERTAS or bool(estourou)}
    if estourou:
        r["aviso"] = f"prazo de {MAX_SEGUNDOS} s esgotado: a pasta nao foi varrida inteira"
    return r


_HANDLERS = {"alertas": _alertas, "quarentena": _quarentena, "varrer": _varrer}


def _chamar(params, ctx: dict) -> dict:
    if not isinstance(params, dict) or params.get("name") not in _HANDLERS:
        raise _ParamsInvalidos("ferramenta desconhecida")
    args = params.get("arguments")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise _ParamsInvalidos("arguments deve ser um objeto")
    try:
        dados, erro = _HANDLERS[params["name"]](args, **ctx), False
    except _ArgInvalido as e:
        dados, erro = {"erro": str(e)}, True
    except Exception as e:  # noqa: BLE001 - a ferramenta nunca derruba o servidor
        dados, erro = {"erro": f"{type(e).__name__}: {e}"}, True
    return {"content": [{"type": "text", "text": json.dumps(dados)}], "isError": erro}


def _resultado(msg: dict, ctx: dict):
    metodo, params = msg.get("method"), msg.get("params")
    if metodo == "initialize":
        pedida = params.get("protocolVersion") if isinstance(params, dict) else None
        return {"protocolVersion": pedida if pedida in PROTOCOLOS else PROTOCOLOS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mandacaru", "version": __version__}}
    if metodo == "ping":
        return {}
    if metodo == "tools/list":
        return {"tools": FERRAMENTAS}
    if metodo == "tools/call":
        return _chamar(params, ctx)
    raise _MetodoDesconhecido(metodo)


def serve(entrada: TextIO, saida: TextIO, *, alertas_path: str | None, quarentena: Quarantine | QuarentenaWindows,
          scanner_factory: Callable[[], StaticScanner]) -> None:
    """Atende mensagens ate o fim da entrada."""
    cache: list[StaticScanner] = []

    def scanner() -> StaticScanner:
        if not cache:  # carregar as regras demora: so no primeiro `varrer`
            cache.append(scanner_factory())
        return cache[0]

    ctx = {"alertas_path": alertas_path, "quarentena": quarentena, "scanner": scanner}

    def envia(d: dict) -> None:
        # ensure_ascii: nome de arquivo com bytes invalidos (surrogates) nao quebra a escrita no stdout
        saida.write(json.dumps({"jsonrpc": "2.0", **d}) + "\n")
        saida.flush()

    for linha in entrada:
        if not linha.strip():
            continue
        try:
            msg = json.loads(linha)
        except ValueError:
            envia({"id": None, "error": {"code": -32700, "message": "JSON invalido"}})
            continue
        if not isinstance(msg, dict):
            envia({"id": None, "error": {"code": -32600, "message": "mensagem invalida"}})
            continue
        if "id" not in msg or "method" not in msg:
            continue  # notificacao (ou resposta do cliente): nao tem resposta
        try:
            envia({"id": msg["id"], "result": _resultado(msg, ctx)})
        except _MetodoDesconhecido:
            envia({"id": msg["id"], "error": {"code": -32601, "message": "metodo desconhecido"}})
        except _ParamsInvalidos as e:
            envia({"id": msg["id"], "error": {"code": -32602, "message": str(e)}})
        except Exception as e:  # noqa: BLE001 - o servidor segue atendendo
            envia({"id": msg["id"], "error": {"code": -32603, "message": type(e).__name__}})
