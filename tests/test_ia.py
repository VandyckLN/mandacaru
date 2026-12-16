"""API interna para modelos de IA: `mandacaru ia mcp` e `mandacaru ia perguntar`."""
import json

from mandacaru.alert_socket import alert_line
from mandacaru.events import Alert, Severity
from mandacaru.ia.alertas import publico, ultimos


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
