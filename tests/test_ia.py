"""API interna para modelos de IA: `mandacaru ia mcp` e `mandacaru ia perguntar`."""
import io
import json

import pytest

from mandacaru.alert_socket import alert_line
from mandacaru.detectors.static import StaticScanner
from mandacaru.events import Alert, Severity
from mandacaru.ia.alertas import publico, ultimos
from mandacaru.ia.cliente import IaError, perguntar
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
    assert not err and "[alerts] json" in dados["aviso"] and "permissao" in dados["aviso"] and dados["alertas"] == []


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
        def scan_tree(self, _, **kw):
            for i in range(300):
                yield Alert(f"r{i}", Severity.HIGH, "s")
    err, dados = _resultado(conversa([_call(1, "varrer", {"caminho": str(tmp_path)})], scanner_factory=Falso)[0])
    assert not err and len(dados["alertas"]) == 200 and dados["truncado"] is True


def test_erro_interno_vira_iserror(tmp_path):
    class Quebrado:
        def scan_tree(self, _, **kw):
            raise RuntimeError("boom")
            yield
    err, dados = _resultado(conversa([_call(1, "varrer", {"caminho": str(tmp_path)})], scanner_factory=Quebrado)[0])
    assert err and "RuntimeError" in dados["erro"]


# --- Tarefa 3: cliente de chat ---

URL = {"MANDACARU_IA_URL": "https://x/v1/", "MANDACARU_IA_MODELO": "m1"}


class HttpFalso:
    def __init__(self, status=200, corpo=None):
        self.status = status
        self.corpo = corpo if corpo is not None else json.dumps(
            {"choices": [{"message": {"role": "assistant", "content": "resposta"}}]}).encode()
        self.reqs = []

    def __call__(self, req, timeout):
        self.reqs.append((req, timeout))
        return self.status, self.corpo


def test_desligado_sem_url():
    with pytest.raises(IaError, match="MANDACARU_IA_URL"):
        perguntar("oi", [], {}, http=HttpFalso())


def test_exige_modelo():
    with pytest.raises(IaError, match="MANDACARU_IA_MODELO"):
        perguntar("oi", [], {"MANDACARU_IA_URL": "https://x/v1"}, http=HttpFalso())


@pytest.mark.parametrize("url", ["http://exemplo.com/v1", "ftp://x/v1", "x/v1", "http://localhost.exemplo.com/v1"])
def test_recusa_url_insegura(url):
    with pytest.raises(IaError, match="https"):
        perguntar("oi", [], {"MANDACARU_IA_URL": url, "MANDACARU_IA_MODELO": "m"}, http=HttpFalso())


@pytest.mark.parametrize("url", ["http://localhost:11434/v1", "http://127.0.0.1/v1", "http://[::1]:8080/v1"])
def test_aceita_http_local(url):
    http = HttpFalso()
    assert perguntar("oi", [], {"MANDACARU_IA_URL": url, "MANDACARU_IA_MODELO": "m"}, http=http) == "resposta"


def test_corpo_formato_openai():
    http = HttpFalso()
    assert perguntar("o que e isso?", [], {**URL, "MANDACARU_IA_CHAVE": "K"}, http=http) == "resposta"
    req, timeout = http.reqs[0]
    assert req.full_url == "https://x/v1/chat/completions" and req.get_method() == "POST" and timeout == 120
    body = json.loads(req.data)
    assert body["model"] == "m1"
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    assert "o que e isso?" in body["messages"][1]["content"]
    assert req.get_header("Authorization") == "Bearer K"
    assert req.get_header("Content-type") == "application/json"


def test_sem_chave_sem_authorization():
    http = HttpFalso()
    perguntar("oi", [], URL, http=http)
    assert http.reqs[0][0].get_header("Authorization") is None


def test_alertas_vao_sem_evidence():
    http = HttpFalso()
    perguntar("explique", [publico(Alert("yara.X", Severity.HIGH, "achado", {"cmd": "segredo"}))], URL, http=http)
    conteudo = json.loads(http.reqs[0][0].data)["messages"][1]["content"]
    assert "yara.X" in conteudo and "segredo" not in conteudo and "evidence" not in conteudo


def test_erro_http_nao_vaza_chave():
    http = HttpFalso(401, b'{"error": "chave SEGREDO123 invalida"}')
    with pytest.raises(IaError) as e:
        perguntar("oi", [], {**URL, "MANDACARU_IA_CHAVE": "SEGREDO123"}, http=http)
    assert "401" in str(e.value) and "SEGREDO123" not in str(e.value)


@pytest.mark.parametrize("corpo", [b'{"error": {"message": "x"}}', b"nao json", b'{"choices": []}',
                                   b'{"choices": [{"message": {"content": null}}]}'])
def test_resposta_inesperada(corpo):
    with pytest.raises(IaError, match="resposta inesperada"):
        perguntar("oi", [], URL, http=HttpFalso(200, corpo))


def test_redirect_vira_status(monkeypatch):
    import urllib.error

    from mandacaru.ia import cliente

    class Opener:
        def open(self, req, timeout):
            raise urllib.error.HTTPError(req.full_url, 302, "Found", {}, io.BytesIO(b""))
    monkeypatch.setattr(cliente, "_OPENER", Opener())
    with pytest.raises(IaError, match="302"):
        perguntar("oi", [], URL)


def test_opener_nao_segue_redirect():
    import urllib.request

    from mandacaru.ia import cliente
    req = urllib.request.Request("https://x/v1/chat/completions", data=b"{}", headers={"Authorization": "Bearer K"})
    h = next(h for h in cliente._OPENER.handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
    assert h.redirect_request(req, None, 302, "Found", {}, "https://outro/") is None


def test_falha_de_rede_vira_iaerror():
    import urllib.error

    def http(req, timeout):
        raise urllib.error.URLError("sem rota")
    with pytest.raises(IaError, match="sem rota"):
        perguntar("oi", [], URL, http=http)


# --- Tarefa 4: CLI ---

def test_mcp_desligado_sem_variavel(monkeypatch, capsys, cfg_vazio):
    from mandacaru.cli import main
    monkeypatch.delenv("MANDACARU_MCP", raising=False)
    assert main(["--config", cfg_vazio, "ia", "mcp"]) == 1
    assert "MANDACARU_MCP=1" in capsys.readouterr().err


def test_mcp_ligado_responde(cfg_vazio):
    from mandacaru.cli import build_parser
    from mandacaru.ia.cli import cmd_ia
    args = build_parser().parse_args(["--config", cfg_vazio, "ia", "mcp"])
    saida = io.StringIO()
    assert cmd_ia(args, env={"MANDACARU_MCP": "1"}, stdin=io.StringIO(_req(1, "tools/list") + "\n"), stdout=saida) == 0
    assert {t["name"] for t in json.loads(saida.getvalue())["result"]["tools"]} == {"alertas", "quarentena", "varrer"}


def test_perguntar_desligado(monkeypatch, capsys, cfg_vazio):
    from mandacaru.cli import main
    monkeypatch.delenv("MANDACARU_IA_URL", raising=False)
    assert main(["--config", cfg_vazio, "ia", "perguntar", "oi"]) == 1
    assert "MANDACARU_IA_URL" in capsys.readouterr().err


@pytest.mark.parametrize("n", ["201", "-1", "x"])
def test_perguntar_alertas_fora_da_faixa(n):
    from mandacaru.cli import build_parser
    with pytest.raises(SystemExit) as e:
        build_parser().parse_args(["ia", "perguntar", "oi", "--alertas", n])
    assert e.value.code == 2


def test_perguntar_com_alertas_sem_arquivo(monkeypatch, capsys, cfg_vazio):
    from mandacaru.cli import main
    monkeypatch.setenv("MANDACARU_IA_URL", "https://x/v1")
    monkeypatch.setenv("MANDACARU_IA_MODELO", "m")
    assert main(["--config", cfg_vazio, "ia", "perguntar", "oi", "--alertas", "5"]) == 1
    assert "[alerts] json" in capsys.readouterr().err


# --- correcoes da revisao final ---

@pytest.fixture
def cfg_vazio(tmp_path):
    p = tmp_path / "vazio.toml"
    p.write_text("", encoding="utf-8")
    return str(p)


def test_quarentena_pasta_inexistente_avisa():
    err, dados = _resultado(conversa([_call(1, "quarentena")])[0])
    assert not err and dados["casos"] == [] and "nao existe" in dados["aviso"]


def test_quarentena_sem_permissao_avisa(tmp_path, monkeypatch):
    from mandacaru.ia import mcp
    monkeypatch.setattr(mcp.os, "access", lambda *a, **k: False)
    err, dados = _resultado(conversa([_call(1, "quarentena")], quarentena=Quarantine(tmp_path))[0])
    assert not err and dados["casos"] == [] and "permissao" in dados["aviso"]


def test_varrer_prazo_estourado(tmp_path, monkeypatch):
    from mandacaru.ia import mcp
    (tmp_path / "eicar.txt").write_text(EICAR, encoding="ascii")
    monkeypatch.setattr(mcp, "MAX_SEGUNDOS", -1)
    err, dados = _resultado(conversa([_call(1, "varrer", {"caminho": str(tmp_path)})])[0])
    assert not err and dados["alertas"] == [] and dados["truncado"] is True and "prazo" in dados["aviso"]


def test_excecao_do_http_client_vira_iaerror():
    import http.client

    def quebra(req, timeout):
        raise http.client.IncompleteRead(b"")
    with pytest.raises(IaError, match="IncompleteRead"):
        perguntar("oi", [], URL, http=quebra)


def test_porta_invalida_vira_iaerror():
    with pytest.raises(IaError, match="MANDACARU_IA_URL"):
        perguntar("oi", [], {"MANDACARU_IA_URL": "https://x:abc/v1", "MANDACARU_IA_MODELO": "m"}, http=HttpFalso())


def test_resposta_com_caractere_fora_do_cp1252(monkeypatch, cfg_vazio):
    import sys

    from mandacaru.cli import main
    from mandacaru.ia import cli as ia_cli
    buf = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(buf, encoding="cp1252"))
    monkeypatch.setattr(ia_cli, "perguntar", lambda *a, **k: "seta → e \U0001F600")
    assert main(["--config", cfg_vazio, "ia", "perguntar", "oi"]) == 0
    sys.stdout.flush()
    assert b"seta \\u2192" in buf.getvalue()


# --- quarentena do app Windows ---

def test_quarentena_do_app_windows(tmp_path):
    from mandacaru.ia.mcp import QuarentenaWindows
    qid = "e0" * 16
    (tmp_path / f"{qid}.json").write_text(json.dumps({
        "id": qid, "caminho_original": "C:\\Users\\fulano\\x.elf", "sha256": "e" * 64, "data": "2026-12-15T19:09:39",
        "regras": ["yara.Gafgyt_Comandos_CnC", "ml.x"], "severidade": "CRITICAL"}), encoding="utf-8")
    (tmp_path / f"{qid}.bin").write_bytes(b"x")
    (tmp_path / f"{'f1' * 16}.json").write_text("nao json", encoding="utf-8")
    (tmp_path / f"{'f2' * 16}.json").write_text('{"sha256": "a"}', encoding="utf-8")  # sem campos obrigatorios
    (tmp_path / "outro.json").write_text("{}", encoding="utf-8")
    err, dados = _resultado(conversa([_call(1, "quarentena")], quarentena=QuarentenaWindows(tmp_path))[0])
    assert not err
    assert dados["casos"] == [{"id": qid, "sha256": "e" * 64, "rule": "yara.Gafgyt_Comandos_CnC, ml.x",
                               "severity": "CRITICAL", "state": "isolado", "quarantined_at": "2026-12-15T19:09:39"}]
    assert "fulano" not in json.dumps(dados)


def test_quarentena_windows_pasta_inexistente_avisa(tmp_path):
    from mandacaru.ia.mcp import QuarentenaWindows
    err, dados = _resultado(conversa([_call(1, "quarentena")], quarentena=QuarentenaWindows(tmp_path / "nao"))[0])
    assert not err and dados["casos"] == [] and "nao existe" in dados["aviso"]


def test_quarentena_padrao_por_sistema():
    from mandacaru.ia.cli import quarentena_padrao
    from mandacaru.ia.mcp import QuarentenaWindows
    q = quarentena_padrao("nt", {"LOCALAPPDATA": "C:\\Dados"})
    assert isinstance(q, QuarentenaWindows) and q.root.replace("/", "\\") == "C:\\Dados\\Mandacaru\\quarantine"
    q = quarentena_padrao("posix", {})
    assert isinstance(q, Quarantine) and q.root == "/var/lib/mandacaru/quarantine"


def test_quarentena_mais_recente_primeiro(tmp_path):
    from mandacaru.ia.mcp import QuarentenaWindows
    lin, win = tmp_path / "linux", tmp_path / "windows"
    lin.mkdir()
    win.mkdir()
    for i, quando in enumerate((10.0, 30.0, 20.0)):
        c = Case(id=f"{i}" * 32, sha256="c" * 64, size=1, original_path="/x", uid=0, gid=0, mode=0o644, mtime=0.0,
                 rule="r", severity="HIGH", summary="s", quarantined_at=quando, expires_at=99.0)
        (lin / f"{c.id}.json").write_text(c.to_json(), encoding="utf-8")
    for i, quando in enumerate(("2026-12-10T10:00:00", "2026-12-15T19:09:39", "2026-12-12T08:00:00")):
        (win / f"{i}{'a' * 31}.json").write_text(json.dumps(
            {"caminho_original": "C:\\x", "sha256": "e" * 64, "data": quando}), encoding="utf-8")
    _, dados = _resultado(conversa([_call(1, "quarentena")], quarentena=Quarantine(lin))[0])
    assert [c["quarantined_at"] for c in dados["casos"]] == [30.0, 20.0, 10.0]
    _, dados = _resultado(conversa([_call(1, "quarentena")], quarentena=QuarentenaWindows(win))[0])
    assert [c["quarantined_at"] for c in dados["casos"]] == [
        "2026-12-15T19:09:39", "2026-12-12T08:00:00", "2026-12-10T10:00:00"]
