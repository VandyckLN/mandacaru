"""\"Ignorar sempre\" pede confirmação nos achados graves e pode ser desfeito na hora."""
from pathlib import Path

import pytest

pytest.importorskip("PySide6")

from mandacaru_win.app import MainWindow  # noqa: E402
from mandacaru_win.scan import (
    Finding,  # noqa: E402
    sha256_file,  # noqa: E402
)
from mandacaru_win.store import TrustList  # noqa: E402
from PySide6.QtCore import QCoreApplication, QEvent, QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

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


def make_win(tmp_path, scanner, *, answer=True):
    win = MainWindow(tmp_path / "dados", scanner)
    _windows.append(win)
    win.msgs = []
    win.asked = []
    win.notify = win.msgs.append
    win.confirm_ignore = lambda t: (win.asked.append(t), answer)[1]
    return win


def wait_scan(win, paths):
    box = []
    loop = QEventLoop()
    win.scan_finished.connect(lambda s: (box.append(s), loop.quit()))
    QTimer.singleShot(10000, loop.quit)
    win.start_scan(paths)
    loop.exec()
    return box[0]


def two_copies(tmp_path, ps_text):
    d = tmp_path / "alvo"
    d.mkdir()
    (d / "a.ps1").write_text(ps_text)
    (d / "copia.ps1").write_text(ps_text)
    return d, d / "a.ps1"


def trusted(tmp_path):
    return TrustList(tmp_path / "dados" / "trust.json").hashes()


def test_ignorar_achado_grave_pergunta_antes_e_diz_quantas_copias(app, tmp_path, scanner, ps_text):
    d, f = two_copies(tmp_path, ps_text)
    win = make_win(tmp_path, scanner)
    wait_scan(win, [d])
    assert win.findings[f].severity >= Severity.HIGH
    win.ignore_finding(f)
    assert len(win.asked) == 1
    q = win.asked[0]
    assert "a.ps1" in q and "1 cópia com o mesmo conteúdo" in q and "não serão mais avisados" in q
    assert "Confiáveis" in q  # diz onde desfazer depois


def test_cancelar_nao_confia_e_mantem_a_linha(app, tmp_path, scanner, ps_text):
    d, f = two_copies(tmp_path, ps_text)
    win = make_win(tmp_path, scanner, answer=False)
    wait_scan(win, [d])
    win.ignore_finding(f)
    assert len(win.findings) == 2 and trusted(tmp_path) == set()
    assert not win.undo_bar.isVisibleTo(win)


def test_desfazer_tira_da_lista_de_confianca_e_volta_as_linhas(app, tmp_path, scanner, ps_text):
    d, f = two_copies(tmp_path, ps_text)
    win = make_win(tmp_path, scanner)
    wait_scan(win, [d])
    win.ignore_finding(f)
    assert win.findings == {} and sha256_file(f) in trusted(tmp_path)
    assert win.undo_bar.isVisibleTo(win) and "a.ps1" in win.lbl_undo.text()
    assert win._undo_timer.isActive()
    win.btn_undo.click()
    assert trusted(tmp_path) == set()
    assert set(win.findings) == {f, d / "copia.ps1"} and win.tree.topLevelItemCount() == 2
    assert not win.undo_bar.isVisibleTo(win)
    assert wait_scan(win, [d]).findings == 2  # e a próxima varredura volta a avisar


def test_barra_de_desfazer_some_sozinha(app, tmp_path, scanner, ps_text):
    d, f = two_copies(tmp_path, ps_text)
    win = make_win(tmp_path, scanner)
    wait_scan(win, [d])
    win.ignore_finding(f)
    assert win._undo_timer.interval() >= 8000
    win._undo_timer.timeout.emit()
    assert not win.undo_bar.isVisibleTo(win)
    assert sha256_file(f) in trusted(tmp_path)  # sumir a barra não desfaz nada


def test_achado_medio_ignora_sem_perguntar_mas_pode_desfazer(app, tmp_path, scanner):
    win = make_win(tmp_path, scanner)
    p = Path("/alvo/leia.txt")
    win._on_found(Finding(p, "ab" * 32, Severity.MEDIUM, [Alert("regra", Severity.MEDIUM, "texto suspeito")]))
    win.ignore_finding(p)
    assert win.asked == [] and win.findings == {}
    assert win.undo_bar.isVisibleTo(win)
    win.undo_ignore()
    assert p in win.findings and trusted(tmp_path) == set()


def test_desfazer_que_falha_ao_salvar_avisa_e_nao_volta_linhas(app, tmp_path, scanner, ps_text, monkeypatch):
    d, f = two_copies(tmp_path, ps_text)
    win = make_win(tmp_path, scanner)
    wait_scan(win, [d])
    win.ignore_finding(f)

    def boom(self, sha):
        raise PermissionError("bloqueado")
    monkeypatch.setattr(TrustList, "remove", boom)
    win.undo_ignore()
    assert win.msgs and "bloqueado" in win.msgs[-1]
    assert win.findings == {}  # continua confiável, então não finge que voltou
