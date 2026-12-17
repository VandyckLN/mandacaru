"""Subcomando `mandacaru ia ...`: servidor MCP (o modelo consulta) e pergunta a um modelo (o Mandacaru pergunta)."""
from __future__ import annotations

import argparse
import io
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from ..config import load_config
from ..events import Severity
from ..quarantine import DEFAULT_DIR, Quarantine
from .alertas import ultimos
from .cliente import IaError, perguntar
from .mcp import MAX_ALERTAS, SEM_ARQUIVO_DE_ALERTAS, QuarentenaWindows, serve


def _n_alertas(texto: str) -> int:
    try:
        n = int(texto)
    except ValueError:
        n = -1
    if not 0 <= n <= MAX_ALERTAS:
        raise argparse.ArgumentTypeError(f"use um numero de 0 a {MAX_ALERTAS}")
    return n


def quarentena_padrao(nome_so: str = os.name, env: Mapping[str, str] = os.environ) -> Quarantine | QuarentenaWindows:
    """No Windows, a do app (mesma pasta que mandacaru_win.store.data_dir); no Linux, a do servico."""
    if nome_so == "nt":
        base = env.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
        return QuarentenaWindows(os.path.join(base, "Mandacaru", "quarantine"))
    return Quarantine(DEFAULT_DIR)


def add_parser(sub) -> None:
    p = sub.add_parser("ia", help="API para modelos de IA (desligada por padrao)")
    s = p.add_subparsers(dest="iacmd", required=True)
    s.add_parser("mcp", help="servidor MCP por stdio, so leitura (liga com MANDACARU_MCP=1)")
    pg = s.add_parser("perguntar", help="pergunta a um modelo de IA (liga com MANDACARU_IA_URL)")
    pg.add_argument("pergunta")
    pg.add_argument("--alertas", type=_n_alertas, default=0, metavar="N",
                    help=f"manda junto os N ultimos alertas, sem evidencia (no maximo {MAX_ALERTAS})")
    p.set_defaults(fn=cmd_ia)


def cmd_ia(args, env=os.environ, stdin=None, stdout=None) -> int:
    from ..cli import CliError, build_classifier  # import local: cli.py importa este modulo
    from ..projeto.cli import _tolerar_codificacao
    cfg = load_config(args.config)
    if args.iacmd == "mcp":
        if env.get("MANDACARU_MCP") != "1":
            raise CliError("servidor MCP desligado: rode com a variavel MANDACARU_MCP=1")
        from ..detectors.static import StaticScanner

        def scanner() -> StaticScanner:
            return StaticScanner(cfg.rule_dirs, cfg.exclude, classifier=build_classifier(cfg, for_scan=True)[0])

        # o cliente manda UTF-8; no Windows o stdin padrao viria em cp1252
        entrada = stdin or io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
        serve(entrada, stdout or sys.stdout, alertas_path=cfg.json_path,
              quarentena=quarentena_padrao(env=env), scanner_factory=scanner)
        return 0
    alertas: list[dict] = []
    if args.alertas:
        if not cfg.json_path:
            raise CliError("--alertas: " + SEM_ARQUIVO_DE_ALERTAS)
        try:
            alertas = ultimos(cfg.json_path, args.alertas, Severity.LOW)
        except OSError as e:
            raise CliError(f"nao foi possivel ler {cfg.json_path}: {e.strerror or e}") from None
    _tolerar_codificacao()  # resposta de modelo traz seta e emoji; stdout redirecionado no Windows e cp1252
    try:
        print(perguntar(args.pergunta, alertas, env), file=stdout or sys.stdout)
    except IaError as e:
        raise CliError(str(e)) from None
    return 0
