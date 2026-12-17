"""Alertas no formato que pode sair para um modelo: os campos do socket, sem `evidence` (linhas de comando, PIDs)."""
from __future__ import annotations

import json
from collections import deque

from ..alert_socket import alert_fields
from ..events import Alert, Severity


def publico(alert: Alert) -> dict:
    d = alert_fields(alert)
    del d["v"]
    return d


def _alerta(linha: str) -> Alert | None:
    try:
        d = json.loads(linha)
        return Alert(str(d["rule"]), Severity[d["severity"]], str(d["summary"]), mitre=list(d.get("mitre") or []),
                     ts=float(d.get("ts", 0)), quarantine_id=d.get("quarantine_id"))
    except (ValueError, KeyError, TypeError):
        return None


def ultimos(path: str, n: int, min_sev: Severity) -> list[dict]:
    """Os `n` alertas mais recentes do JSON Lines com severidade >= `min_sev`. Linha invalida e pulada."""
    # shortcut: le o arquivo inteiro; trocar pela base SQLite quando o PR #38 entrar
    fila: deque[Alert] = deque(maxlen=n)
    with open(path, encoding="utf-8", errors="replace") as fh:
        for linha in fh:
            a = _alerta(linha)
            if a is not None and a.severity >= min_sev:
                fila.append(a)
    return [publico(a) for a in fila]
