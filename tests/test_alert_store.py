"""Banco de alertas: ID, gravacao isolada, vereditos append-only com cadeia de hash e ponto de export."""
import json
import os
import sqlite3

import pytest

from mandacaru.alert_ids import ULID_RE, ensure_identity, fingerprint, new_ulid
from mandacaru.alert_store import MAX_EVIDENCIA, MAX_TEXTO, AlertStore, BancoInseguro, VereditoRecusado, store_sink
from mandacaru.config import load_config
from mandacaru.decisions import DecisionLog
from mandacaru.events import Alert, Severity
from mandacaru.export import alert_record, export_sink, verdict_exporter

SHA = "a" * 64


def alerta(rule="yara.Teste", sev=Severity.MEDIUM, **ev):
    ev.setdefault("path", "/home/ana/Downloads/x.sh")
    ev.setdefault("sha256", SHA)
    return ensure_identity(Alert(rule, sev, "resumo", evidence=ev, mitre=["T1059"]))


@pytest.fixture
def pasta(tmp_path):
    d = tmp_path / "alerts"
    d.mkdir(mode=0o700)
    return d


@pytest.fixture
def store(pasta, tmp_path):
    s = AlertStore(pasta / "alerts.db", log=DecisionLog(tmp_path / "decisions.jsonl"))
    yield s
    s.close()


# ------------------------------------------------------------------ identidade
def test_ulid_tem_26_caracteres_crockford_e_ordena_pelo_tempo():
    a, b = new_ulid(1_000.0), new_ulid(2_000.0)
    assert ULID_RE.match(a) and ULID_RE.match(b)
    assert a < b
    assert len({new_ulid() for _ in range(1000)}) == 1000


def test_impressao_digital_e_regra_mais_alvo():
    a = Alert("yara.X", Severity.HIGH, "s", evidence={"sha256": SHA.upper(), "path": "/a"})
    b = Alert("yara.X", Severity.HIGH, "s", evidence={"sha256": SHA, "path": "/outro"})
    c = Alert("yara.Y", Severity.HIGH, "s", evidence={"sha256": SHA})
    assert fingerprint(a) == fingerprint(b)  # mesmo arquivo, mesmo hash, outro caminho
    assert fingerprint(a) != fingerprint(c)  # outra regra no mesmo arquivo nao se confunde
    exe = Alert("behavior.x", Severity.HIGH, "s", evidence={"exe": "/usr/bin/bash", "pid": 1})
    assert fingerprint(exe) is not None
    assert fingerprint(Alert("vuln.x", Severity.LOW, "s")) is None


def test_ensure_identity_nao_troca_id_existente():
    a = Alert("r", Severity.LOW, "s", id="01ARZ3NDEKTSV4RRFFQ69G5FAV")
    assert ensure_identity(a).id == "01ARZ3NDEKTSV4RRFFQ69G5FAV"


def test_jsonl_leva_id_e_impressao_digital_sem_perder_campos_antigos():
    d = json.loads(alerta().to_json())
    assert ULID_RE.match(d["id"]) and len(d["fingerprint"]) == 64
    assert {"rule", "severity", "summary", "evidence", "mitre", "ts", "quarantine_id"} <= d.keys()


# ------------------------------------------------------------------ isolamento do banco
def test_banco_novo_e_0600_e_fica_em_pasta_0700(store, pasta):
    assert os.stat(pasta / "alerts.db").st_mode & 0o777 == 0o600


def test_cria_a_pasta_do_banco_so_para_o_dono(tmp_path):
    s = AlertStore(tmp_path / "novo" / "alerts.db")
    s.close()
    assert os.stat(tmp_path / "novo").st_mode & 0o077 == 0


def test_recusa_pasta_com_permissao_de_grupo(tmp_path):
    d = tmp_path / "aberta"
    d.mkdir()
    d.chmod(0o750)
    with pytest.raises(BancoInseguro, match="permissao"):
        AlertStore(d / "alerts.db")


def test_recusa_arquivo_com_permissao_aberta(pasta):
    db = pasta / "alerts.db"
    db.touch()
    db.chmod(0o644)
    with pytest.raises(BancoInseguro, match="permissao"):
        AlertStore(db)


def test_recusa_banco_symlink(pasta, tmp_path):
    alvo = tmp_path / "alvo.db"
    alvo.touch(mode=0o600)
    (pasta / "alerts.db").symlink_to(alvo)
    with pytest.raises(BancoInseguro, match="symlink"):
        AlertStore(pasta / "alerts.db")


def test_recusa_pasta_symlink(pasta, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(pasta)
    with pytest.raises(BancoInseguro, match="symlink"):
        AlertStore(link / "alerts.db")


def test_recusa_hard_link(pasta, tmp_path):
    fora = tmp_path / "fora.db"
    fora.touch(mode=0o600)
    os.link(fora, pasta / "alerts.db")
    with pytest.raises(BancoInseguro, match="hard link"):
        AlertStore(pasta / "alerts.db")


def test_recusa_banco_dentro_da_quarentena(tmp_path):
    q = tmp_path / "quarantine"
    (q / "alerts").mkdir(parents=True, mode=0o700)
    with pytest.raises(BancoInseguro, match="quarentena"):
        AlertStore(q / "alerts" / "alerts.db", forbidden_roots=[q])


def test_recusa_banco_corrompido(pasta):
    db = pasta / "alerts.db"
    db.write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)
    db.chmod(0o600)
    with pytest.raises((BancoInseguro, sqlite3.DatabaseError)):
        AlertStore(db)


def test_extensoes_desligadas_e_esquema_nao_confiavel(store):
    assert store._db.execute("PRAGMA trusted_schema").fetchone()[0] == 0
    assert store._db.execute("PRAGMA secure_delete").fetchone()[0] == 1


# ------------------------------------------------------------------ alertas
def test_grava_e_le_o_alerta(store):
    a = alerta(pid=42)
    assert store.add(a) is True
    assert store.add(a) is False  # mesmo ID nao duplica
    d = store.get(a.id)
    assert d["rule"] == "yara.Teste" and d["severity"] == "MEDIUM" and d["estado"] == "novo"
    assert d["sha256"] == SHA and d["pid"] == 42 and d["mitre"] == ["T1059"]
    assert d["evidence"]["path"] == "/home/ana/Downloads/x.sh"


def test_alerta_sem_id_e_erro(store):
    with pytest.raises(ValueError, match="sem id"):
        store.add(Alert("r", Severity.LOW, "s"))


def test_texto_hostil_entra_como_dado_e_nao_como_sql(store):
    hostil = "/tmp/'); DROP TABLE alertas; --\x1b[31m\udcff.sh"
    a = alerta(path=hostil)
    a.summary = "x' OR '1'='1"
    store.add(a)
    store.add(alerta())
    d = store.get(a.id)
    assert d["path"].startswith("/tmp/'); DROP TABLE alertas; --\x1b[31m")  # guardado como veio
    assert "�" in d["path"]  # surrogate virou U+FFFD, nao derruba a gravacao
    assert d["summary"] == "x' OR '1'='1"
    assert len(store.listar()) == 2
    assert store.listar(regra="yara.Teste' OR '1'='1") == []


def test_bytes_do_arquivo_nunca_sao_guardados(store):
    a = alerta(trecho=b"\x7fELF" + b"\x00" * 100, strings=[b"MZ", "texto"])
    store.add(a)
    ev = store.get(a.id)["evidence"]
    assert ev["trecho"] == "<bytes omitidos: 104>"
    assert ev["strings"] == ["<bytes omitidos: 2>", "texto"]
    raw = store._db.execute("SELECT evidence FROM alertas WHERE id = ?", (a.id,)).fetchone()[0]
    assert "ELF" not in raw


def test_evidencia_grande_e_limitada(store):
    a = alerta(cmdline=["x" * 100_000] + ["y"] * 500, fundo={"a": {"b": {"c": {"d": {"e": 1}}}}})
    store.add(a)
    raw = store._db.execute("SELECT evidence FROM alertas WHERE id = ?", (a.id,)).fetchone()[0]
    assert len(raw.encode()) <= MAX_EVIDENCIA
    ev = json.loads(raw)
    assert len(ev["cmdline"][0]) == MAX_TEXTO + 1
    assert ev["cmdline"][-1] == "<omitidos: 401>"
    assert ev["fundo"]["a"]["b"]["c"] == "<omitido: profundidade>"


def test_evidencia_que_nao_cabe_fica_so_com_o_alvo(store):
    a = alerta(**{f"k{i}": ["z" * MAX_TEXTO] * 50 for i in range(50)})
    store.add(a)
    ev = store.get(a.id)["evidence"]
    assert ev["_truncada"] is True and ev["sha256"] == SHA


def test_alertas_sao_append_only(store):
    a = alerta()
    store.add(a)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._db.execute("UPDATE alertas SET severity = 0")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._db.execute("DELETE FROM alertas")


def test_listar_filtra_e_limita(store):
    baixo = alerta(sev=Severity.LOW)
    baixo.ts = 100.0
    alto = alerta(rule="behavior.x", sev=Severity.HIGH)
    alto.ts = 200.0
    store.add(baixo)
    store.add(alto)
    assert [d["id"] for d in store.listar()] == [alto.id, baixo.id]
    assert [d["id"] for d in store.listar(severidade_min=Severity.HIGH)] == [alto.id]
    assert [d["id"] for d in store.listar(desde=150.0)] == [alto.id]
    assert [d["id"] for d in store.listar(regra="yara.Teste")] == [baixo.id]
    assert len(store.listar(limite=1)) == 1
    assert "evidence" not in store.listar()[0]
    with pytest.raises(ValueError):
        store.listar(estado="qualquer")


def test_store_sink_nunca_levanta(store, capsys):
    sink = store_sink(store)
    store.close()
    sink(alerta())
    assert "erro gravando alerta no banco" in capsys.readouterr().err


# ------------------------------------------------------------------ vereditos
def test_fluxo_de_vereditos_e_estado(store, tmp_path):
    a = alerta()
    store.add(a)
    store.marcar(a.id, "falso_positivo", motivo="script do projeto", por="ana", uid=1000, canal="cli",
                 humano=True)
    assert store.estado(a.id) == "falso_positivo"
    store.marcar(a.id, "reaberto", motivo="mudou de ideia", por="ana", canal="cli", humano=True)
    assert store.estado(a.id) == "reaberto"
    store.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    d = store.get(a.id)
    assert d["estado"] == "positivo"
    assert [v["veredito"] for v in d["vereditos"]] == ["falso_positivo", "reaberto", "positivo"]
    assert d["vereditos"][0]["por"] == "ana" and d["vereditos"][0]["uid"] == 1000
    assert d["vereditos"][0]["ts"] > 0  # quem e quando, para auditoria
    assert [x["id"] for x in store.listar(estado="positivo")] == [a.id]
    assert store.listar(estado="novo") == []


def test_veredito_vai_antes_para_o_decision_log(store, tmp_path):
    a = alerta()
    store.add(a)
    v = store.marcar(a.id, "falso_positivo", motivo="ok", por="ana", uid=1000, canal="api", humano=True)
    linhas = [json.loads(x) for x in (tmp_path / "decisions.jsonl").read_text().splitlines()]
    assert linhas[-1]["action"] == "falso_positivo" and linhas[-1]["by"] == "ana"
    assert linhas[-1]["detail"]["alert_id"] == a.id and linhas[-1]["detail"]["hash"] == v["hash"]


def test_sem_log_gravavel_o_veredito_nao_entra(pasta, tmp_path):
    s = AlertStore(pasta / "alerts.db", log=DecisionLog(tmp_path / "nao" / "existe.jsonl"))
    a = alerta()
    s.add(a)
    with pytest.raises(OSError):
        s.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    assert s.estado(a.id) == "novo"
    s.close()


def test_agente_nao_marca_falso_positivo_em_high_sem_humano(store):
    a = alerta(sev=Severity.HIGH)
    store.add(a)
    with pytest.raises(VereditoRecusado):
        store.marcar(a.id, "falso_positivo", motivo="parece ok", por="agente", canal="mcp", humano=False)
    store.marcar(a.id, "positivo", por="agente", canal="mcp", humano=False)  # positivo pode
    assert store.estado(a.id) == "positivo"


def test_escopo_regra_hash_so_por_humano_e_com_impressao(store):
    a = alerta(sev=Severity.LOW)
    sem_alvo = ensure_identity(Alert("vuln.x", Severity.LOW, "s"))
    store.add(a)
    store.add(sem_alvo)
    with pytest.raises(VereditoRecusado):
        store.marcar(a.id, "falso_positivo", motivo="m", por="agente", canal="mcp", humano=False,
                     escopo="regra_hash")
    with pytest.raises(ValueError, match="impressao"):
        store.marcar(sem_alvo.id, "falso_positivo", motivo="m", por="ana", canal="cli", humano=True,
                     escopo="regra_hash")
    store.marcar(a.id, "falso_positivo", motivo="m", por="ana", canal="cli", humano=True, escopo="regra_hash")


@pytest.mark.parametrize("kw, erro", [
    ({"veredito": "talvez"}, "veredito invalido"),
    ({"escopo": "tudo"}, "escopo invalido"),
    ({"canal": "http"}, "canal invalido"),
    ({"veredito": "falso_positivo", "motivo": "  "}, "precisa de motivo"),
    ({"veredito": "reaberto", "escopo": "regra_hash"}, "reabrir"),
])
def test_veredito_invalido_e_erro(store, kw, erro):
    a = alerta()
    store.add(a)
    args = {"veredito": "positivo", "motivo": "", "por": "ana", "canal": "cli", "humano": True, **kw}
    v = args.pop("veredito")
    with pytest.raises(ValueError, match=erro):
        store.marcar(a.id, v, **args)


def test_veredito_de_alerta_inexistente(store):
    with pytest.raises(KeyError):
        store.marcar("01ARZ3NDEKTSV4RRFFQ69G5FAV", "positivo", por="ana", canal="cli", humano=True)


def test_vereditos_sao_append_only(store):
    a = alerta()
    store.add(a)
    store.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._db.execute("UPDATE vereditos SET veredito = 'falso_positivo'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._db.execute("DELETE FROM vereditos")


# ------------------------------------------------------------------ integridade
def _marcar_varios(store, n=3):
    a = alerta()
    store.add(a)
    for i in range(n):
        store.marcar(a.id, "positivo" if i % 2 == 0 else "reaberto", por="ana", canal="cli", humano=True)
    return a


def _como_atacante(store, sql, *args):
    """Quem tem root pode tirar os gatilhos; a cadeia de hash e que acusa."""
    for t in ("vereditos_sem_update", "vereditos_sem_delete", "alertas_sem_update"):
        store._db.execute(f"DROP TRIGGER {t}")
    store._db.execute(sql, args)


def test_cadeia_intacta_verifica(store, tmp_path):
    _marcar_varios(store)
    r = store.verificar(tmp_path / "decisions.jsonl")
    assert r.ok and r.vereditos == 3


def test_veredito_alterado_e_acusado(store):
    _marcar_varios(store)
    _como_atacante(store, "UPDATE vereditos SET veredito = 'falso_positivo' WHERE seq = 2")
    r = store.verificar()
    assert not r.ok and r.problema == "veredito alterado" and r.seq == 2


def test_veredito_do_meio_apagado_e_acusado(store):
    _marcar_varios(store)
    _como_atacante(store, "DELETE FROM vereditos WHERE seq = 2")
    r = store.verificar()
    assert not r.ok and "cadeia quebrada" in r.problema and r.seq == 3


def test_veredito_do_fim_apagado_e_acusado_pelo_log(store, tmp_path):
    _marcar_varios(store)
    _como_atacante(store, "DELETE FROM vereditos WHERE seq = 3")
    assert store.verificar().ok  # so o banco nao ve o corte do fim
    r = store.verificar(tmp_path / "decisions.jsonl")
    assert not r.ok and "sumiu" in r.problema


def test_alerta_alterado_depois_do_veredito_e_acusado(store):
    a = _marcar_varios(store, 1)
    _como_atacante(store, "UPDATE alertas SET severity = 0 WHERE id = ?", a.id)
    r = store.verificar()
    assert not r.ok and "alerta alterado" in r.problema


# ------------------------------------------------------------------ estatistica e export
def test_falsos_positivos_por_regra(store):
    a, b, c = alerta(), alerta(), alerta(rule="behavior.x", exe="/bin/sh")
    for x in (a, b, c):
        store.add(x)
    store.marcar(a.id, "falso_positivo", motivo="m", por="ana", canal="cli", humano=True)
    store.marcar(b.id, "positivo", por="ana", canal="cli", humano=True)
    assert store.falsos_positivos_por_regra() == {
        "behavior.x": {"alertas": 1, "falso_positivo": 0, "positivo": 0},
        "yara.Teste": {"alertas": 2, "falso_positivo": 1, "positivo": 1},
    }


def test_export_de_alerta_e_veredito_sem_evidencia(pasta):
    enviados = []
    s = AlertStore(pasta / "alerts.db", on_veredito=verdict_exporter(enviados.append))
    a = alerta(cmdline=["bash", "-c", "segredo"])
    export_sink(enviados.append)(a)
    s.add(a)
    s.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    s.close()
    assert [e["tipo"] for e in enviados] == ["alerta", "veredito"]
    assert enviados[0]["id"] == a.id and "evidence" not in enviados[0] and "segredo" not in json.dumps(enviados)
    assert enviados[1]["alert_id"] == a.id and enviados[1]["veredito"] == "positivo"


def test_export_que_falha_nao_derruba_nada(pasta, capsys):
    def quebrado(_):
        raise ConnectionError("SIEM fora do ar")
    s = AlertStore(pasta / "alerts.db", on_veredito=verdict_exporter(quebrado))
    a = alerta()
    export_sink(quebrado)(a)
    s.add(a)
    s.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    assert s.estado(a.id) == "positivo"
    s.close()
    assert capsys.readouterr().err.count("SIEM fora do ar") == 2


def test_registro_de_export_tem_id_mesmo_sem_passar_pelo_motor():
    assert ULID_RE.match(alert_record(Alert("r", Severity.LOW, "s"))["id"])


# ------------------------------------------------------------------ config
def test_config_alerts_db(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('[alerts]\ndb = "/var/lib/mandacaru/alerts/alerts.db"\n')
    assert load_config(p).db_path == "/var/lib/mandacaru/alerts/alerts.db"
    p.write_text('[alerts]\ndb = ""\n')
    assert load_config(p).db_path == ""


# ------------------------------------------------------------------ falhas do banco
class _InsertDeVereditoFalha:
    """Conexao que falha no INSERT do veredito (como disco cheio), depois de a linha ja estar no log."""
    def __init__(self, real):
        self._real = real

    def execute(self, sql, *args):
        if sql.startswith("INSERT INTO vereditos"):
            raise sqlite3.OperationalError("database or disk is full")
        return self._real.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_veredito_que_o_banco_nao_gravou_e_cancelado_no_log(store, tmp_path):
    a = alerta()
    store.add(a)
    store.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    real = store._db
    store._db = _InsertDeVereditoFalha(real)
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        store.marcar(a.id, "falso_positivo", motivo="m", por="ana", canal="cli", humano=True)
    store._db = real
    assert store.estado(a.id) == "positivo"
    linhas = [json.loads(x) for x in (tmp_path / "decisions.jsonl").read_text().splitlines()]
    assert [x["action"] for x in linhas] == ["positivo", "falso_positivo", "veredito_cancelado"]
    assert linhas[2]["detail"]["hash"] == linhas[1]["detail"]["hash"]
    assert store.verificar(tmp_path / "decisions.jsonl").ok  # falha do banco nao vira falso alarme


def test_banco_cheio_para_de_gravar_alertas_mas_aceita_vereditos(store, capsys):
    a = alerta()
    assert store.add(a)
    store.max_bytes = 1
    b, c = alerta(), alerta()
    assert store.add(b) is False and store.add(c) is False
    assert store.get(b.id) is None
    assert capsys.readouterr().err.count("banco de alertas cheio") == 1  # avisa uma vez, nao a cada alerta
    store.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    assert store.estado(a.id) == "positivo"


def test_integridade_checada_depois_da_abertura(pasta):
    s = AlertStore(pasta / "alerts.db", checar=False)
    assert s.checar_integridade() is True
    s.close()


def test_banco_corrompido_achado_depois_da_abertura_fica_desligado(pasta, monkeypatch, capsys):
    s = AlertStore(pasta / "alerts.db", checar=False)
    a = alerta()
    s.add(a)

    class Ruim:
        def execute(self, sql, *args):
            return type("R", (), {"fetchone": lambda self: ("*** in database main *** Page 3: corrompida",)})()

        def close(self):
            pass

    monkeypatch.setattr("mandacaru.alert_store.sqlite3.connect", lambda *a, **k: Ruim())
    assert s.checar_integridade() is False
    monkeypatch.undo()
    assert "banco corrompido" in capsys.readouterr().err
    assert s.add(alerta()) is False
    with pytest.raises(BancoInseguro, match="corrompido"):
        s.marcar(a.id, "positivo", por="ana", canal="cli", humano=True)
    s.close()
