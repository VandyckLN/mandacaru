"""Ponto de extensao para mandar alertas e vereditos para fora (SIEM). Nada aqui liga sozinho.

Um exportador e so uma funcao que recebe um registro (dict) no formato abaixo. Os concretos (syslog RFC 5424,
JSON ECS, webhook) entram depois, desligados por padrao, cada um com fila em disco e saneamento no estilo de
`telemetry/`. O motor liga um exportador com `export_sink`; o banco liga o mesmo exportador nos vereditos com
`AlertStore(on_veredito=verdict_exporter(exp))`, para o SIEM fechar o caso do lado dele.

O registro nunca leva a evidencia completa (linhas de comando, PIDs, trechos do arquivo): so o que identifica
o alerta. Texto do alerta continua nao confiavel para quem recebe.
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

from ..alert_ids import ensure_identity
from ..events import Alert, Severity, safe_text

RECORD_VERSION = 1
Exporter = Callable[[dict[str, Any]], None]


def alert_record(alert: Alert) -> dict[str, Any]:
    ensure_identity(alert)
    ev = alert.evidence
    return {"v": RECORD_VERSION, "tipo": "alerta", "id": alert.id, "fingerprint": alert.fingerprint,
            "ts": alert.ts, "severity": alert.severity.name, "rule": alert.rule,
            "summary": safe_text(alert.summary), "mitre": list(alert.mitre), "quarantine_id": alert.quarantine_id,
            "sha256": ev.get("sha256"), "path": safe_text(ev["path"]) if isinstance(ev.get("path"), str) else None}


def verdict_record(v: dict[str, Any]) -> dict[str, Any]:
    keys = ("alert_id", "veredito", "escopo", "motivo", "por", "uid", "canal", "humano", "ts", "hash")
    return {"v": RECORD_VERSION, "tipo": "veredito", **{k: v.get(k) for k in keys}}


def _safe_call(exporter: Exporter, record: dict[str, Any]) -> None:
    try:
        exporter(record)
    except Exception as exc:  # noqa: BLE001 - SIEM fora do ar nunca derruba a deteccao
        print(f"[mandacaru] aviso: exportar {record.get('tipo')} falhou: {exc}", file=sys.stderr)


def export_sink(exporter: Exporter, min_sev: Severity = Severity.LOW):
    """AlertSink que entrega o registro do alerta ao exportador, sem nunca levantar."""
    def _sink(alert: Alert):
        if alert.severity >= min_sev or alert.quarantine_id:
            _safe_call(exporter, alert_record(alert))
    return _sink


def verdict_exporter(exporter: Exporter) -> Callable[[dict[str, Any]], None]:
    """Callback para `AlertStore(on_veredito=...)`."""
    return lambda v: _safe_call(exporter, verdict_record(v))
