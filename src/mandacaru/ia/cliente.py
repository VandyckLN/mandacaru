"""Cliente de chat no formato da OpenAI (`/chat/completions`): serve OpenAI, Gemini, Anthropic, Ollama e LM Studio.

Desligado sem MANDACARU_IA_URL. A chave (MANDACARU_IA_CHAVE) so vai no cabecalho Authorization, nunca em
mensagem de erro, e nao segue redirecionamento: um 3xx e erro, entao a chave nunca vai parar em outro host.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from http.client import HTTPException
from typing import Callable

from .. import __version__

Http = Callable[[urllib.request.Request, float], "tuple[int, bytes]"]

MAX_BODY = 1024 * 1024
TIMEOUT = 120.0
_LOCAIS = {"localhost", "127.0.0.1", "::1"}
SISTEMA = ("Voce e um analista de seguranca ajudando o usuario do Mandacaru (antivirus/EDR). "
           "Responda em portugues.")


class IaError(Exception):
    """Erro de uso ou do provedor; a mensagem pode ir para o usuario."""


class _SemRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # o urllib levanta HTTPError com o 3xx


_OPENER = urllib.request.build_opener(_SemRedirect)


def _default_http(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAX_BODY)


def _endpoint(env: Mapping[str, str]) -> str:
    url = env.get("MANDACARU_IA_URL", "").strip()
    if not url:
        raise IaError("conversa com modelo de IA desligada: defina MANDACARU_IA_URL (ex.: https://api.openai.com/v1)")
    partes = urllib.parse.urlsplit(url)
    if not (partes.scheme == "https" or (partes.scheme == "http" and partes.hostname in _LOCAIS)):
        raise IaError("MANDACARU_IA_URL precisa usar https (http so para localhost)")
    try:
        partes.port  # noqa: B018 - a propriedade levanta ValueError com porta invalida
    except ValueError:
        raise IaError("MANDACARU_IA_URL tem uma porta invalida") from None
    return url.rstrip("/") + "/chat/completions"


def perguntar(pergunta: str, alertas: list[dict], env: Mapping[str, str], http: Http = _default_http) -> str:
    """Manda a pergunta (e os alertas, ja sem `evidence`) ao modelo e devolve o texto da resposta."""
    url = _endpoint(env)
    modelo = env.get("MANDACARU_IA_MODELO", "").strip()
    if not modelo:
        raise IaError("defina MANDACARU_IA_MODELO com o nome do modelo (ex.: gpt-4o-mini, llama3.2)")
    conteudo = pergunta
    if alertas:
        conteudo += "\n\nAlertas recentes do Mandacaru (JSON):\n" + json.dumps(alertas, ensure_ascii=False, indent=1)
    corpo = {"model": modelo, "messages": [{"role": "system", "content": SISTEMA},
                                           {"role": "user", "content": conteudo}]}
    headers = {"Content-Type": "application/json", "User-Agent": f"mandacaru/{__version__}"}
    chave = env.get("MANDACARU_IA_CHAVE", "").strip()
    if chave:
        headers["Authorization"] = f"Bearer {chave}"
    # ensure_ascii: resumo com bytes invalidos (surrogates) nao quebra o encode do corpo
    req = urllib.request.Request(url, data=json.dumps(corpo).encode(), headers=headers, method="POST")
    try:
        status, resposta = http(req, TIMEOUT)
    except (OSError, HTTPException) as e:  # HTTPException: IncompleteRead e afins nao sao OSError
        motivo = getattr(e, "reason", None) or type(e).__name__
        raise IaError(f"nao foi possivel falar com o provedor: {motivo}") from None
    if status != 200:
        # so o status: o corpo pode ecoar a chave
        raise IaError(f"o provedor respondeu com status {status}")
    try:
        texto = json.loads(resposta)["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError):
        texto = None
    if not isinstance(texto, str):
        raise IaError("resposta inesperada do provedor")
    return texto
