"""O motor da ID a todo alerta que sai, e o monitor grava no banco sem quebrar jsonl nem socket."""
import io
import json
import os

from mandacaru import cli
from mandacaru.alert_ids import ULID_RE
from mandacaru.alert_socket import alert_line
from mandacaru.alert_store import AlertStore
from mandacaru.config import Config
from mandacaru.engine import Engine, jsonl_sink, publish
from mandacaru.events import Alert, Severity


def test_emit_da_id_e_impressao_digital_antes_dos_sinks():
    vistos = []
    eng = Engine([lambda a: vistos.append((a.id, a.fingerprint))])
    eng.emit(Alert("yara.X", Severity.HIGH, "s", evidence={"path": "/a", "sha256": "b" * 64}))
    assert ULID_RE.match(vistos[0][0]) and len(vistos[0][1]) == 64


def test_repetido_dentro_do_dedup_nao_ganha_id_novo():
    vistos = []
    eng = Engine([vistos.append])
    a = Alert("r", Severity.LOW, "s", evidence={"path": "/a", "pid": 1})
    b = Alert("r", Severity.LOW, "s", evidence={"path": "/a", "pid": 1})
    assert eng.emit(a) and not eng.emit(b)
    assert len(vistos) == 1 and b.id is None


def test_jsonl_do_motor_leva_o_id():
    fh = io.StringIO()
    Engine([jsonl_sink(fh)]).emit(Alert("r", Severity.LOW, "s"))
    assert ULID_RE.match(json.loads(fh.getvalue())["id"])


def test_publish_da_id_a_alerta_que_nao_passa_pelo_motor():
    vistos = []
    publish([vistos.append], Alert("vuln.cve_local", Severity.HIGH, "s"))
    assert ULID_RE.match(vistos[0].id)


def test_socket_v1_nao_muda():
    a = Alert("r", Severity.HIGH, "s", id="01ARZ3NDEKTSV4RRFFQ69G5FAV", fingerprint="f" * 64)
    assert set(json.loads(alert_line(a))) == {"v", "ts", "severity", "rule", "summary", "mitre"}


def test_build_sinks_grava_no_banco(tmp_path):
    d = tmp_path / "alerts"
    d.mkdir(mode=0o700)
    db = d / "alerts.db"
    sinks, stops = cli.build_sinks(Config(db_path=str(db)))
    a = Alert("r", Severity.HIGH, "s")
    publish(sinks, a)
    for s in stops:
        s()
    store = AlertStore(db)
    assert store.get(a.id)["rule"] == "r"
    store.close()


def test_build_sinks_com_banco_inseguro_avisa_e_segue(tmp_path, capsys):
    d = tmp_path / "aberta"
    d.mkdir()
    os.chmod(d, 0o755)
    sinks, stops = cli.build_sinks(Config(db_path=str(d / "alerts.db")))
    assert len(sinks) == 1 and stops == []  # so o console: a deteccao continua
    assert "banco de alertas desligado" in capsys.readouterr().err
