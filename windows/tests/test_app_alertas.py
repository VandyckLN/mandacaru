"""Varredura automática avisa achados Altos e Críticos, com ou sem bandeja do sistema."""
from pathlib import Path

import pytest

pytest.importorskip("PySide6")

from mandacaru_win.app import MainWindow, background_alert_text  # noqa: E402
from mandacaru_win.scan import Finding, ScanSummary  # noqa: E402
from PySide6.QtCore import QCoreApplication, QEvent  # noqa: E402
from PySide6.QtWidgets import QApplication, QSystemTrayIcon  # noqa: E402

from mandacaru.events import Alert, Severity  # noqa: E402

_windows: list = []


@pytest.fixture(scope="session")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _close_windows():
    yield
    while _windows:
        w = _windows.pop()
        w.close()
        w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)


class FakeTray:
    def __init__(self):
        self.msgs: list[tuple[str, str, object]] = []

    def isVisible(self):  # noqa: N802 - API Qt
        return True

    def showMessage(self, title, text, icon, ms):  # noqa: N802 - API Qt
        self.msgs.append((title, text, icon))

    def hide(self):
        pass

    def deleteLater(self):  # noqa: N802 - API Qt
        pass


def make_win(tmp_path, scanner, *, tray=True):
    win = MainWindow(tmp_path / "dados", scanner)
    _windows.append(win)
    win.msgs = []
    win.notify = win.msgs.append
    win._tray = FakeTray() if tray else None
    return win


def finding(name: str, sev: Severity) -> Finding:
    return Finding(Path("/alvo") / name, name * 8, sev, [Alert("regra", sev, f"motivo de {name}")])


def summary(n: int) -> ScanSummary:
    return ScanSummary(0.0, ["/alvo"], 10, n, 0.1, True)


def run_background(win, findings):
    win._background_scan = True
    win._bg_alerted_sev = None
    for f in findings:
        win._on_found(f)
    win._on_done(summary(len(findings)))


# ---------------------------------------------------------------- texto do resumo
def test_texto_do_resumo_conta_so_altos_e_criticos():
    assert background_alert_text([finding("a", Severity.MEDIUM), finding("b", Severity.LOW)]) is None
    title, text, critical = background_alert_text([finding("a", Severity.HIGH)])
    assert not critical and "1 arquivo suspeito: 1 de severidade alta" in text and "CRÍTICA" not in title
    title, text, critical = background_alert_text(
        [finding("a", Severity.CRITICAL), finding("b", Severity.HIGH), finding("c", Severity.HIGH),
         finding("d", Severity.MEDIUM)])
    assert critical and "CRÍTICA" in title
    assert "3 arquivos suspeitos: 1 crítico, 2 de severidade alta" in text


def test_texto_do_resumo_com_todos_da_mesma_severidade():
    assert "2 arquivos suspeitos: 2 críticos." in background_alert_text(
        [finding("a", Severity.CRITICAL), finding("b", Severity.CRITICAL)])[1]
    assert "2 arquivos suspeitos: 2 de severidade alta." in background_alert_text(
        [finding("a", Severity.HIGH), finding("b", Severity.HIGH)])[1]


# ---------------------------------------------------------------- com bandeja
def test_achado_alto_na_varredura_automatica_gera_aviso(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner)
    run_background(win, [finding("a.sh", Severity.HIGH)])
    assert len(win._tray.msgs) == 1  # um achado só: o aviso imediato basta, sem resumo repetido
    title, text, icon = win._tray.msgs[0]
    assert "a.sh" in text and "motivo de a.sh" in text
    assert icon == QSystemTrayIcon.MessageIcon.Warning


def test_critico_depois_de_alto_avisa_de_novo_e_resume_no_fim(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner)
    run_background(win, [finding("a.sh", Severity.HIGH), finding("b.sh", Severity.HIGH),
                         finding("c.ps1", Severity.CRITICAL), finding("d.ps1", Severity.CRITICAL)])
    titles = [m[0] for m in win._tray.msgs]
    assert len(titles) == 3  # primeiro Alto, primeiro Crítico (escalou) e o resumo
    assert "c.ps1" in win._tray.msgs[1][1] and win._tray.msgs[1][2] == QSystemTrayIcon.MessageIcon.Critical
    assert "4 arquivos suspeitos: 2 críticos, 2 de severidade alta" in win._tray.msgs[2][1]


def test_achado_medio_nao_gera_aviso(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner)
    run_background(win, [finding("a.txt", Severity.MEDIUM)])
    assert win._tray.msgs == []


def test_varredura_manual_nao_usa_a_bandeja(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner)
    win._background_scan = False
    win._on_found(finding("a.sh", Severity.HIGH))
    win._on_done(summary(1))
    assert win._tray.msgs == [] and win.msgs == []


# ---------------------------------------------------------------- sem bandeja
def test_sem_bandeja_o_resumo_aparece_na_janela(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner, tray=False)
    run_background(win, [finding("a.sh", Severity.HIGH), finding("b.ps1", Severity.CRITICAL)])
    assert len(win.msgs) == 1  # só o resumo do fim, sem um aviso por achado
    assert "2 arquivos suspeitos: 1 crítico, 1 de severidade alta" in win.msgs[0]
    assert "aba Varredura" in win.msgs[0]


def test_sem_bandeja_falha_ainda_avisa_o_que_ja_foi_achado(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner, tray=False)
    win._background_scan = True
    win._on_found(finding("a.sh", Severity.HIGH))
    win._on_failed("disco sumiu")
    assert any("1 arquivo suspeito" in m for m in win.msgs)
