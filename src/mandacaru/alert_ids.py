"""Identidade dos alertas: um ID unico por alerta (ULID) e uma impressao digital para agrupar repetidos.

O ID nasce quando o alerta sai do motor e acompanha o alerta no alerts.jsonl e no banco de alertas,
para que um veredito (positivo ou falso positivo) aponte sempre para o mesmo alerta.

A impressao digital junta a regra com o que identifica o alvo (SHA-256 do arquivo, senao o executavel,
senao o caminho). E o que um falso positivo de escopo `regra_hash` vai usar: vale para aquela regra naquele
arquivo, sem calar as outras regras no mesmo arquivo.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import time

from .events import Alert

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")


def new_ulid(ts: float | None = None) -> str:
    """ULID: 48 bits de milissegundos + 80 bits aleatorios, em base32 de Crockford (26 caracteres).

    Ordena pelo momento em que foi criado e nao revela nada do alerta.
    """
    ms = int((time.time() if ts is None else ts) * 1000) & ((1 << 48) - 1)
    n = (ms << 80) | secrets.randbits(80)
    return "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1))


def fingerprint(alert: Alert) -> str | None:
    """Hash de regra + alvo. None quando o alerta nao tem alvo estavel (sem sha256, exe nem path)."""
    ev = alert.evidence
    for kind in ("sha256", "exe", "path"):
        value = ev.get(kind)
        if isinstance(value, str) and value:
            if kind == "sha256":
                value = value.lower()
            raw = f"v1\0{alert.rule}\0{kind}\0{value}".encode("utf-8", "surrogatepass")
            return hashlib.sha256(raw).hexdigest()
    return None


def ensure_identity(alert: Alert) -> Alert:
    """Da ID e impressao digital ao alerta que ainda nao tem. Nunca troca um ID ja dado."""
    if alert.id is None:
        alert.id = new_ulid()
    if alert.fingerprint is None:
        alert.fingerprint = fingerprint(alert)
    return alert
