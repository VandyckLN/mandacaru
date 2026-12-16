"""API interna para modelos de IA: `mandacaru ia mcp` e `mandacaru ia perguntar`."""
import io
import json

import pytest

from mandacaru.alert_socket import alert_line
from mandacaru.detectors.static import StaticScanner
from mandacaru.events import Alert, Severity
from mandacaru.ia.alertas import publico, ultimos
from mandacaru.ia.mcp import serve
from mandacaru.quarantine import Case, Quarantine


def _grava(p, alertas_ou_linhas):
    linhas = [a.to_json() if isinstance(a, Alert) else a for a in alertas_ou_linhas]
    p.write_text("\n".join(linhas) + "\n", encoding="utf-8")


# --- Tarefa 1: leitura de alertas ---

def test_ultimos_filtra_severidade_e_tira_evidence(tmp_path):
    p = tmp_path / "a.jsonl"
    _grava(p, [Alert("r.low", Severity.LOW, "baixo", {"cmd": "segredo"}),
               "lixo {", '{"rule": "x", "severity": "NAOEXISTE", "summary": "s"}', "[1, 2]",
               Alert("r.high", Severity.HIGH, "alto", {"cmd": "segredo"})])
    out = ultimos(str(p), 10, Severity.MEDIUM)
    assert [a["rule"] for a in out] == ["r.high"]
    assert "evidence" not in out[0] and "segredo" not in json.dumps(out)


def test_ultimos_devolve_os_n_mais_recentes(tmp_path):
    p = tmp_path / "a.jsonl"
    _grava(p, [Alert(f"r{i}", Severity.HIGH, "s") for i in range(5)])
    assert [a["rule"] for a in ultimos(str(p), 2, Severity.LOW)] == ["r3", "r4"]


def test_alert_line_inalterado():
    a = Alert("r", Severity.HIGH, "resumo", {"cmd": "x"}, ["T1059"], ts=1.5, quarantine_id="ab" * 16)
    esperado = json.dumps({"v": 1, **publico(a)}, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    assert alert_line(a) == esperado
    assert set(publico(a)) == {"ts", "severity", "rule", "summary", "mitre", "quarantine_id"}


# --- Tarefa 2: servidor MCP ---

EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _req(i, method, params=None):
    d = {"jsonrpc": "2.0", "id": i, "method": method}
    if params is not None:
        d["params"] = params
    return json.dumps(d)


def _call(i, nome, args=None):
    params = {"name": nome}
    if args is not None:
        params["arguments"] = args
    return _req(i, "tools/call", params)


def conversa(linhas, *, alertas_path=None, quarentena=None, scanner_factory=StaticScanner):
    saida = io.StringIO()
    serve(io.StringIO("\n".join(linhas) + "\n"), saida, alertas_path=alertas_path,
          quarentena=quarentena or Quarantine("nao-existe"), scanner_factory=scanner_factory)
    return [json.loads(linha) for linha in saida.getvalue().splitlines()]  # toda linha de saida e JSON


def _resultado(resp):
    r = resp["result"]
    return r["isError"], json.loads(r["content"][0]["text"])


def test_initialize_e_lista_tres_ferramentas():
    r = conversa([_req(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                         "clientInfo": {"name": "t", "version": "0"}}),
                  _req(2, "tools/list")])
    init = r[0]["result"]
    assert init["protocolVersion"] == "2024-11-05"
    assert "tools" in init["capabilities"] and init["serverInfo"]["name"] == "mandacaru"
    tools = r[1]["result"]["tools"]
    assert {t["name"] for t in tools} == {"alertas", "quarentena", "varrer"}
    assert all(t["inputSchema"]["type"] == "object" for t in tools)


def test_versao_desconhecida_recebe_a_atual():
    r = conversa([_req(1, "initialize", {"protocolVersion": "1999-01-01"})])
    assert r[0]["result"]["protocolVersion"] == "2025-06-18"


def test_notificacao_nao_tem_resposta_e_ping():
    r = conversa(['{"jsonrpc":"2.0","method":"notifications/initialized"}', _req(7, "ping")])
    assert r == [{"jsonrpc": "2.0", "id": 7, "result": {}}]


def test_metodo_desconhecido():
    assert conversa([_req(1, "resources/list")])[0]["error"]["code"] == -32601


def test_json_invalido_e_o_servidor_segue():
    r = conversa(["{", "", _req(2, "ping")])
    assert r[0]["error"]["code"] == -32700 and r[0]["id"] is None
    assert r[1]["result"] == {}


@pytest.mark.parametrize("params", [{"name": "apagar"}, {"name": "alertas", "arguments": [1]}, [1], {}])
def test_ferramenta_desconhecida_ou_params_invalidos(params):
    assert conversa([_req(1, "tools/call", params)])[0]["error"]["code"] == -32602


def test_mensagem_que_nao_e_objeto():
    assert conversa(["[1, 2]"])[0]["error"]["code"] == -32600


def test_alertas_sem_arquivo_configurado():
    err, dados = _resultado(conversa([_call(1, "alertas", {})])[0])
    assert not err and "[alerts] json" in dados["aviso"] and dados["alertas"] == []


@pytest.mark.parametrize("args", [{"n": 0}, {"n": 201}, {"n": "x"}, {"n": True}, {"severidade_minima": "XX"}])
def test_alertas_argumento_invalido(tmp_path, args):
    p = tmp_path / "a.jsonl"
    p.write_text("", encoding="utf-8")
    err, _ = _resultado(conversa([_call(1, "alertas", args)], alertas_path=str(p))[0])
    assert err


def test_alertas_arguments_ausente_usa_padroes(tmp_path):
    p = tmp_path / "a.jsonl"
    _grava(p, [Alert(f"r{i}", Severity.LOW, "s", {"cmd": "segredo"}) for i in range(60)])
    for msg in (_call(1, "alertas"), _req(2, "tools/call", {"name": "alertas", "arguments": None})):
        err, dados = _resultado(conversa([msg], alertas_path=str(p))[0])
        assert not err and len(dados["alertas"]) == 50 and "segredo" not in json.dumps(dados)


def test_quarentena_sem_dados_pessoais(tmp_path):
    case = Case(id="ab" * 16, sha256="c" * 64, size=3, original_path="/home/fulano/x", uid=1000, gid=1000,
                mode=0o644, mtime=0.0, rule="EICAR_Test_File", severity="HIGH", summary="s",
                quarantined_at=1.0, expires_at=2.0, analysis={"verdict": "malicioso", "sources": {}})
    (tmp_path / f"{case.id}.json").write_text(case.to_json(), encoding="utf-8")
    err, dados = _resultado(conversa([_call(1, "quarentena")], quarentena=Quarantine(tmp_path))[0])
    assert not err
    assert dados["casos"] == [{"id": case.id, "sha256": "c" * 64, "size": 3, "rule": "EICAR_Test_File",
                               "severity": "HIGH", "summary": "s", "state": "isolado", "quarantined_at": 1.0,
                               "veredito": "malicioso"}]
    assert "fulano" not in json.dumps(dados)


def test_varrer_acha_eicar(tmp_path):
    (tmp_path / "eicar.txt").write_text(EICAR, encoding="ascii")  # .com: o Defender bloqueia a leitura
    err, dados = _resultado(conversa([_call(1, "varrer", {"caminho": str(tmp_path)})])[0])
    assert not err and "yara.EICAR_Test_File" in [a["rule"] for a in dados["alertas"]]
    assert all("evidence" not in a for a in dados["alertas"]) and dados["truncado"] is False


@pytest.mark.parametrize("args", [{}, {"caminho": 3}, {"caminho": "nao/existe/mesmo"}])
def test_varrer_caminho_invalido(args):
    err, _ = _resultado(conversa([_call(1, "varrer", args)])[0])
    assert err


def test_varrer_limita_200(tmp_path):
    class Falso:
        def scan_tree(self, _):
            for i in range(300):
                yield Alert(f"r{i}", Severity.HIGH, "s")
    err, dados = _resultado(conversa([_call(1, "varrer", {"caminho": str(tmp_path)})], scanner_factory=Falso)[0])
    assert not err and len(dados["alertas"]) == 200 and dados["truncado"] is True


def test_erro_interno_vira_iserror(tmp_path):
    class Quebrado:
        def scan_tree(self, _):
            raise RuntimeError("boom")
            yield
    err, dados = _resultado(conversa([_call(1, "varrer", {"caminho": str(tmp_path)})], scanner_factory=Quebrado)[0])
    assert err and "RuntimeError" in dados["erro"]
