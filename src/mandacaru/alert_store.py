"""Banco local de alertas: guarda cada alerta com seu ID e o veredito de triagem (positivo ou falso positivo).

E a base da futura API e do MCP de triagem. Regras de seguranca, porque o conteudo vem de arquivos hostis:

- So metadados. O arquivo analisado nunca entra aqui: nem bytes, nem trechos binarios. A evidencia e limitada
  em tamanho e profundidade, e valores `bytes` viram so o tamanho.
- Todo texto do alerta (caminho, resumo, strings, linha de comando) e entrada nao confiavel: so entra por
  consulta parametrizada e sai como dado bruto. Quem mostra (CLI, API, MCP) passa por `projeto.achado.exibivel`
  e marca o texto como nao confiavel.
- Isolado: arquivo proprio, numa pasta so do dono do servico (0700), arquivo 0600, sem symlink nem hard link,
  nunca dentro da quarentena. SQLite nao abre rede; extensoes ficam desligadas e o esquema nao e confiavel
  (`trusted_schema=OFF`).
- Auditoria: alertas e vereditos sao append-only (gatilhos recusam UPDATE e DELETE). Cada veredito leva o hash
  do anterior e o hash do alerta que julgou, e e gravado antes no `DecisionLog` (append-only, fora do banco).
  `verificar()` refaz a cadeia e acusa veredito alterado, alerta alterado depois do veredito e, com o log,
  vereditos apagados do fim.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .decisions import DecisionLog
from .events import Alert, Severity, safe_text

DEFAULT_DB = "/var/lib/mandacaru/alerts/alerts.db"
SCHEMA_VERSION = 1

VEREDITOS = ("positivo", "falso_positivo", "reaberto")
ESCOPOS = ("este_alerta", "regra_hash")
CANAIS = ("cli", "api", "mcp", "sistema")
_ACAO_NO_LOG = {"positivo": "positivo", "falso_positivo": "falso_positivo", "reaberto": "reabrir"}
GENESIS = "0" * 64

# limites: um arquivo hostil nao pode encher o disco pela evidencia nem por milhares de alertas
MAX_BANCO = 256 * 1024 * 1024  # passou disso, alertas novos ficam so no alerts.jsonl (que gira)
MAX_TEXTO = 4096
MAX_ITENS = 100
MAX_PROFUNDIDADE = 4
MAX_EVIDENCIA = 64 * 1024
MAX_RESUMO = 1024
MAX_MOTIVO = 2000
MAX_LIMITE = 1000

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS meta (chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alertas (
    id TEXT PRIMARY KEY,
    fingerprint TEXT,
    ts REAL NOT NULL,
    rule TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
    summary TEXT NOT NULL,
    mitre TEXT NOT NULL,
    sha256 TEXT,
    path TEXT,
    exe TEXT,
    pid INTEGER,
    quarantine_id TEXT,
    evidence TEXT NOT NULL,
    gravado_em REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS alertas_ts ON alertas (ts);
CREATE INDEX IF NOT EXISTS alertas_rule ON alertas (rule);
CREATE INDEX IF NOT EXISTS alertas_fp ON alertas (fingerprint);
CREATE TABLE IF NOT EXISTS vereditos (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL REFERENCES alertas (id),
    veredito TEXT NOT NULL CHECK (veredito IN {VEREDITOS}),
    escopo TEXT NOT NULL CHECK (escopo IN {ESCOPOS}),
    motivo TEXT NOT NULL,
    por TEXT NOT NULL,
    uid INTEGER,
    canal TEXT NOT NULL CHECK (canal IN {CANAIS}),
    humano INTEGER NOT NULL CHECK (humano IN (0, 1)),
    ts REAL NOT NULL,
    alerta_hash TEXT NOT NULL,
    hash_anterior TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS vereditos_alerta ON vereditos (alert_id, seq);
CREATE TRIGGER IF NOT EXISTS alertas_sem_update BEFORE UPDATE ON alertas
    BEGIN SELECT RAISE(ABORT, 'alertas sao append-only'); END;
CREATE TRIGGER IF NOT EXISTS alertas_sem_delete BEFORE DELETE ON alertas
    BEGIN SELECT RAISE(ABORT, 'alertas sao append-only'); END;
CREATE TRIGGER IF NOT EXISTS vereditos_sem_update BEFORE UPDATE ON vereditos
    BEGIN SELECT RAISE(ABORT, 'vereditos sao append-only'); END;
CREATE TRIGGER IF NOT EXISTS vereditos_sem_delete BEFORE DELETE ON vereditos
    BEGIN SELECT RAISE(ABORT, 'vereditos sao append-only'); END;
"""

_ALERT_COLS = ("id", "fingerprint", "ts", "rule", "severity", "summary", "mitre", "sha256", "path", "exe", "pid",
               "quarantine_id", "evidence")
_VEREDITO_COLS = ("seq", "alert_id", "veredito", "escopo", "motivo", "por", "uid", "canal", "humano", "ts",
                  "alerta_hash", "hash_anterior", "hash")


class BancoInseguro(OSError):
    """O banco ou a pasta dele nao esta isolado (dono, permissao, symlink, hard link, local) ou esta corrompido."""


class VereditoRecusado(PermissionError):
    """O veredito fere a politica de triagem (ex.: agente marcando falso positivo em HIGH sem humano)."""


@dataclass(frozen=True)
class Verificacao:
    ok: bool
    vereditos: int
    problema: str | None = None
    seq: int | None = None


def _texto(value: Any, limite: int = MAX_TEXTO) -> str:
    s = safe_text(str(value))
    return s if len(s) <= limite else s[:limite] + "…"


def limitar_evidencia(obj: Any, profundidade: int = 0) -> Any:
    """Copia a evidencia so com tipos JSON, cortando texto, listas e profundidade. `bytes` vira so o tamanho:
    conteudo do arquivo analisado nunca e guardado."""
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return f"<bytes omitidos: {len(obj)}>"
    if isinstance(obj, str):
        return _texto(obj)
    if profundidade >= MAX_PROFUNDIDADE:
        return "<omitido: profundidade>"
    if isinstance(obj, dict):
        out = {}
        for i, (k, v) in enumerate(obj.items()):
            if i >= MAX_ITENS:
                out["_omitidos"] = len(obj) - MAX_ITENS
                break
            out[_texto(k, 256)] = limitar_evidencia(v, profundidade + 1)
        return out
    if isinstance(obj, (list, tuple, set, frozenset)):
        items = list(obj)
        out = [limitar_evidencia(v, profundidade + 1) for v in items[:MAX_ITENS]]
        if len(items) > MAX_ITENS:
            out.append(f"<omitidos: {len(items) - MAX_ITENS}>")
        return out
    return _texto(obj)


def _evidencia_json(evidence: dict) -> str:
    raw = json.dumps(limitar_evidencia(evidence), ensure_ascii=False, sort_keys=True)
    if len(raw.encode("utf-8")) <= MAX_EVIDENCIA:
        return raw
    # grande demais mesmo cortada: fica so o que identifica o alvo
    keep = {k: limitar_evidencia(evidence.get(k)) for k in ("sha256", "path", "exe", "pid") if k in evidence}
    keep["_truncada"] = True
    return json.dumps(keep, ensure_ascii=False, sort_keys=True)


def _canon(d: dict) -> bytes:
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hash_alerta(row: dict) -> str:
    return hashlib.sha256(_canon({k: row[k] for k in _ALERT_COLS})).hexdigest()


def _hash_veredito(row: dict) -> str:
    campos = {k: row[k] for k in _VEREDITO_COLS if k not in ("seq", "hash")}
    return hashlib.sha256(row["hash_anterior"].encode() + b"\n" + _canon(campos)).hexdigest()


def _str_ou_none(value: Any, limite: int = MAX_TEXTO) -> str | None:
    return _texto(value, limite) if isinstance(value, str) and value else None


def _check_owner_and_mode(st: os.stat_result, what: str) -> None:
    if not hasattr(os, "geteuid"):  # Windows: o monitor (e este banco) e so Linux
        return
    if st.st_uid != os.geteuid():
        raise BancoInseguro(f"{what}: dono e uid {st.st_uid}, esperado {os.geteuid()}")
    if st.st_mode & 0o077:
        raise BancoInseguro(f"{what}: permissao {stat.S_IMODE(st.st_mode):o} aberta demais (use 0700/0600)")


def _inside(path: Path, roots: Iterable[str | os.PathLike]) -> bool:
    for r in roots:
        try:
            if path.is_relative_to(Path(r).resolve(strict=False)):
                return True
        except (OSError, RuntimeError):
            continue
    return False


class AlertStore:
    """Banco SQLite de alertas e vereditos. Seguro para varias threads (uma conexao com lock)."""

    def __init__(self, path: str | os.PathLike = DEFAULT_DB, *, log: DecisionLog | None = None,
                 forbidden_roots: Iterable[str | os.PathLike] = (),
                 on_veredito: Callable[[dict], None] | None = None, max_bytes: int = MAX_BANCO,
                 checar: bool = True):
        """`checar=False` pula o quick_check (que le o banco inteiro): quem abre na partida do monitor roda
        `checar_integridade()` numa thread depois, para nao atrasar a deteccao."""
        self.path = Path(path)
        self.log = log
        self.on_veredito = on_veredito
        self.max_bytes = max_bytes
        self._cheio = False
        self._corrompido: str | None = None
        self._lock = threading.Lock()
        self._prepare(list(forbidden_roots))
        self._db = sqlite3.connect(self.path, timeout=2.0, isolation_level=None, check_same_thread=False)
        try:
            self._harden(checar)
            self._db.executescript(_SCHEMA)
            self._db.execute("INSERT OR IGNORE INTO meta VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
            self._page_size = self._db.execute("PRAGMA page_size").fetchone()[0]
        except BaseException:
            self._db.close()
            raise

    # ---------------------------------------------------------------- abertura isolada
    def _prepare(self, forbidden: list) -> None:
        parent = self.path.parent
        if not parent.exists():
            parent.mkdir(mode=0o700)
        pst = os.lstat(parent)
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            raise BancoInseguro(f"{parent}: pasta do banco nao pode ser symlink")
        _check_owner_and_mode(pst, str(parent))
        if _inside(parent.resolve(strict=True), forbidden):
            raise BancoInseguro(f"{parent}: o banco nao pode ficar dentro da quarentena")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            if os.path.islink(self.path):
                raise BancoInseguro(f"{self.path}: o banco nao pode ser symlink") from exc
            raise
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BancoInseguro(f"{self.path}: nao e um arquivo comum")
        if st.st_nlink != 1:
            raise BancoInseguro(f"{self.path}: tem hard link; recusado")
        _check_owner_and_mode(st, str(self.path))

    def _harden(self, checar: bool) -> None:
        db = self._db
        if hasattr(db, "enable_load_extension"):
            db.enable_load_extension(False)
        for pragma in ("trusted_schema=OFF", "secure_delete=ON", "foreign_keys=ON", "cell_size_check=ON",
                       "journal_mode=WAL", "synchronous=NORMAL"):
            db.execute(f"PRAGMA {pragma}")
        if checar:
            problema = _quick_check(db)
            if problema:
                raise BancoInseguro(f"{self.path}: banco corrompido ({problema})")

    def checar_integridade(self) -> bool:
        """quick_check numa conexao so de leitura, sem segurar o lock dos alertas. Banco corrompido fica
        desligado: alertas novos so no alerts.jsonl e nenhum veredito entra."""
        try:
            db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2.0)
            try:
                if hasattr(db, "enable_load_extension"):
                    db.enable_load_extension(False)
                db.execute("PRAGMA trusted_schema=OFF")
                problema = _quick_check(db)
            finally:
                db.close()
        except sqlite3.Error as exc:
            problema = str(exc)
        if problema:
            self._corrompido = problema
            print(f"[mandacaru] banco corrompido, desligado: {self.path} ({problema})", file=sys.stderr)
            return False
        return True

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---------------------------------------------------------------- alertas
    def add(self, alert: Alert) -> bool:
        """Grava o alerta (precisa de ID). Devolve False se o ID ja estava gravado, ou se o banco esta cheio
        ou corrompido (o alerta continua no alerts.jsonl)."""
        if not alert.id:
            raise ValueError("alerta sem id: passe por alert_ids.ensure_identity antes")
        if self._corrompido:
            return False
        ev = alert.evidence if isinstance(alert.evidence, dict) else {}
        pid = ev.get("pid")
        row = (alert.id, alert.fingerprint, float(alert.ts), _texto(alert.rule, 256), int(alert.severity),
               _texto(alert.summary, MAX_RESUMO),
               json.dumps([_texto(m, 64) for m in alert.mitre][:MAX_ITENS], ensure_ascii=False),
               _str_ou_none(ev.get("sha256"), 128), _str_ou_none(ev.get("path")), _str_ou_none(ev.get("exe")),
               pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
               _str_ou_none(alert.quarantine_id, 128), _evidencia_json(ev), time.time())
        with self._lock:
            if self._db.execute("PRAGMA page_count").fetchone()[0] * self._page_size >= self.max_bytes:
                if not self._cheio:
                    self._cheio = True
                    print(f"[mandacaru] banco de alertas cheio ({self.max_bytes // 2**20} MiB): alertas novos so "
                          f"no alerts.jsonl; vereditos continuam", file=sys.stderr)
                return False
            cur = self._db.execute(f"INSERT OR IGNORE INTO alertas ({', '.join(_ALERT_COLS)}, gravado_em) "
                                   f"VALUES ({', '.join('?' * (len(_ALERT_COLS) + 1))})", row)
        return cur.rowcount == 1

    def _alert_row(self, alert_id: str) -> dict | None:
        cur = self._db.execute(f"SELECT {', '.join(_ALERT_COLS)} FROM alertas WHERE id = ?", (alert_id,))
        r = cur.fetchone()
        return dict(zip(_ALERT_COLS, r, strict=True)) if r else None

    @staticmethod
    def _public_alert(row: dict) -> dict:
        d = dict(row)
        d["severity"] = Severity(d["severity"]).name
        d["mitre"] = json.loads(d["mitre"])
        d["evidence"] = json.loads(d["evidence"])
        return d

    def get(self, alert_id: str) -> dict | None:
        """Alerta, estado atual e historico de vereditos. Texto do alerta e nao confiavel: escape ao mostrar."""
        with self._lock:
            row = self._alert_row(alert_id)
            if row is None:
                return None
            hist = self._db.execute(f"SELECT {', '.join(_VEREDITO_COLS)} FROM vereditos WHERE alert_id = ? "
                                    "ORDER BY seq", (alert_id,)).fetchall()
        d = self._public_alert(row)
        d["vereditos"] = [dict(zip(_VEREDITO_COLS, h, strict=True)) for h in hist]
        d["estado"] = d["vereditos"][-1]["veredito"] if hist else "novo"
        return d

    def estado(self, alert_id: str) -> str:
        """novo, positivo, falso_positivo ou reaberto (o ultimo veredito vale)."""
        with self._lock:
            if self._alert_row(alert_id) is None:
                raise KeyError(alert_id)
            r = self._db.execute("SELECT veredito FROM vereditos WHERE alert_id = ? ORDER BY seq DESC LIMIT 1",
                                 (alert_id,)).fetchone()
        return r[0] if r else "novo"

    def listar(self, *, desde: float | None = None, severidade_min: Severity | None = None,
             regra: str | None = None, estado: str | None = None, limite: int = 100) -> list[dict]:
        """Alertas mais novos primeiro, sem a evidencia (resumo para listagem)."""
        if estado is not None and estado not in ("novo", *VEREDITOS):
            raise ValueError(f"estado invalido: {estado!r}")
        limite = max(1, min(int(limite), MAX_LIMITE))
        ultimo = ("(SELECT v.veredito FROM vereditos v WHERE v.alert_id = a.id ORDER BY v.seq DESC LIMIT 1)")
        where, args = [], []
        if desde is not None:
            where.append("a.ts >= ?")
            args.append(float(desde))
        if severidade_min is not None:
            where.append("a.severity >= ?")
            args.append(int(severidade_min))
        if regra is not None:
            where.append("a.rule = ?")
            args.append(regra)
        if estado is not None:
            where.append(f"COALESCE({ultimo}, 'novo') = ?")
            args.append(estado)
        cols = [c for c in _ALERT_COLS if c != "evidence"]
        sql = (f"SELECT {', '.join('a.' + c for c in cols)}, COALESCE({ultimo}, 'novo') FROM alertas a "
               f"{'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY a.ts DESC, a.id DESC LIMIT ?")
        with self._lock:
            rows = self._db.execute(sql, (*args, limite)).fetchall()
        out = []
        for r in rows:
            d = dict(zip(cols, r[:-1], strict=True))
            d["severity"] = Severity(d["severity"]).name
            d["mitre"] = json.loads(d["mitre"])
            d["estado"] = r[-1]
            out.append(d)
        return out

    def falsos_positivos_por_regra(self) -> dict[str, dict[str, int]]:
        """Por regra: quantos alertas, quantos estao como falso positivo e quantos como positivo."""
        sql = """
            SELECT a.rule, COUNT(*),
                   SUM(e.ultimo = 'falso_positivo'), SUM(e.ultimo = 'positivo')
            FROM alertas a LEFT JOIN (
                SELECT alert_id, veredito AS ultimo FROM vereditos v
                WHERE seq = (SELECT MAX(seq) FROM vereditos w WHERE w.alert_id = v.alert_id)
            ) e ON e.alert_id = a.id GROUP BY a.rule ORDER BY a.rule"""
        with self._lock:
            rows = self._db.execute(sql).fetchall()
        return {r[0]: {"alertas": r[1], "falso_positivo": r[2] or 0, "positivo": r[3] or 0} for r in rows}

    # ---------------------------------------------------------------- vereditos
    def marcar(self, alert_id: str, veredito: str, *, motivo: str = "", por: str, uid: int | None = None,
               canal: str, humano: bool, escopo: str = "este_alerta") -> dict:
        """Registra um veredito (append-only). Grava primeiro no DecisionLog: sem a linha no log, nao vale.

        Politica (a API e o MCP herdam daqui): um falso positivo e uma lista de permissao, e um agente
        comprometido marcando FP e evasao. Por isso falso positivo em HIGH ou CRITICAL, e todo escopo
        `regra_hash`, exigem humano. Um veredito nunca solta quarentena nem confia no arquivo.
        """
        if veredito not in VEREDITOS:
            raise ValueError(f"veredito invalido: {veredito!r}; use um de {', '.join(VEREDITOS)}")
        if escopo not in ESCOPOS:
            raise ValueError(f"escopo invalido: {escopo!r}; use um de {', '.join(ESCOPOS)}")
        if canal not in CANAIS:
            raise ValueError(f"canal invalido: {canal!r}; use um de {', '.join(CANAIS)}")
        if veredito == "reaberto" and escopo != "este_alerta":
            raise ValueError("reabrir vale so para este_alerta")
        motivo = _texto(motivo.strip(), MAX_MOTIVO) if isinstance(motivo, str) else ""
        if veredito == "falso_positivo" and not motivo:
            raise ValueError("falso positivo precisa de motivo")
        por = _texto(por, 128)
        humano = bool(humano)
        if self._corrompido:
            raise BancoInseguro(f"{self.path}: banco corrompido ({self._corrompido}); veredito nao gravado")
        with self._lock:
            row = self._alert_row(alert_id)
            if row is None:
                raise KeyError(alert_id)
            if veredito == "falso_positivo" and not humano and (row["severity"] >= Severity.HIGH
                                                                 or escopo == "regra_hash"):
                raise VereditoRecusado("falso positivo em HIGH/CRITICAL ou de escopo regra_hash exige humano")
            if escopo == "regra_hash" and not row["fingerprint"]:
                raise ValueError("alerta sem impressao digital: use escopo este_alerta")
            self._db.execute("BEGIN IMMEDIATE")
            no_log = False
            try:
                last =self._db.execute("SELECT hash FROM vereditos ORDER BY seq DESC LIMIT 1").fetchone()
                v = {"alert_id": alert_id, "veredito": veredito, "escopo": escopo, "motivo": motivo, "por": por,
                     "uid": uid, "canal": canal, "humano": int(humano), "ts": time.time(),
                     "alerta_hash": _hash_alerta(row), "hash_anterior": last[0] if last else GENESIS}
                v["hash"] = _hash_veredito(v)
                if self.log is not None:  # levanta OSError: sem log, o veredito nao entra
                    self.log.record(_ACAO_NO_LOG[veredito], case_id=row["quarantine_id"], sha256=row["sha256"],
                                    path=row["path"], by=por, uid=uid,
                                    detail={"alert_id": alert_id, "rule": row["rule"], "escopo": escopo,
                                            "canal": canal, "humano": humano, "motivo": motivo,
                                            "hash": v["hash"]})
                    no_log = True
                cur = self._db.execute(f"INSERT INTO vereditos ({', '.join(_VEREDITO_COLS[1:])}) "
                                       f"VALUES ({', '.join('?' * (len(_VEREDITO_COLS) - 1))})",
                                       tuple(v[k] for k in _VEREDITO_COLS[1:]))
                self._db.execute("COMMIT")
            except BaseException as exc:
                if self._db.in_transaction:  # disco cheio no COMMIT: o SQLite pode ja ter desfeito sozinho
                    self._db.execute("ROLLBACK")
                if no_log:
                    self._cancelar_no_log(row, v, exc)
                raise
            v["seq"] = cur.lastrowid
        if self.on_veredito is not None:
            try:
                self.on_veredito(dict(v))
            except Exception as exc:  # noqa: BLE001 - export (SIEM) nunca desfaz nem trava o veredito
                print(f"[mandacaru] aviso: exportar veredito falhou: {exc}", file=sys.stderr)
        return v

    def _cancelar_no_log(self, row: dict, v: dict, exc: BaseException) -> None:
        """O veredito ja foi para o log, mas o banco nao gravou: avisa no log que ele nao vale, para o
        `verificar` nao confundir com veredito apagado."""
        # shortcut: se o processo morrer entre o log e o COMMIT, a linha fica sem cancelamento e o verificar
        # acusa; reconciliar na abertura quando a API ou a CLI de verificacao existirem
        try:
            self.log.record("veredito_cancelado", case_id=row["quarantine_id"], sha256=row["sha256"],
                            path=row["path"], by="sistema",
                            detail={"alert_id": v["alert_id"], "hash": v["hash"], "erro": type(exc).__name__})
        except (OSError, ValueError) as e:
            print(f"[mandacaru] aviso: nao deu para cancelar no log o veredito {v['hash']}: {e}", file=sys.stderr)

    def verificar(self, log_path: str | os.PathLike | None = None) -> Verificacao:
        """Refaz a cadeia de vereditos. Com `log_path` (decisions.jsonl), confere que todo veredito do log
        continua no banco, o que acusa vereditos apagados do fim da cadeia."""
        with self._lock:
            rows = self._db.execute(f"SELECT {', '.join(_VEREDITO_COLS)} FROM vereditos ORDER BY seq").fetchall()
            alerts = {}
            for r in rows:
                if r[1] not in alerts:
                    alerts[r[1]] = self._alert_row(r[1])
        prev = GENESIS
        hashes = set()
        for r in rows:
            v = dict(zip(_VEREDITO_COLS, r, strict=True))
            if v["hash_anterior"] != prev:
                return Verificacao(False, len(rows), "cadeia quebrada (veredito removido ou fora de ordem)", v["seq"])
            if _hash_veredito(v) != v["hash"]:
                return Verificacao(False, len(rows), "veredito alterado", v["seq"])
            a = alerts.get(v["alert_id"])
            if a is None or _hash_alerta(a) != v["alerta_hash"]:
                return Verificacao(False, len(rows), "alerta alterado depois do veredito", v["seq"])
            prev = v["hash"]
            hashes.add(v["hash"])
        if log_path is not None:
            for h in _log_hashes(log_path):
                if h not in hashes:
                    return Verificacao(False, len(rows), "veredito do log sumiu do banco")
        return Verificacao(True, len(rows))


def _quick_check(db: sqlite3.Connection) -> str | None:
    """None se o banco esta inteiro, senao o primeiro problema que o SQLite achou."""
    result = db.execute("PRAGMA quick_check").fetchone()
    return None if result and result[0] == "ok" else (result[0] if result else "?")


def _log_hashes(log_path: str | os.PathLike) -> list[str]:
    """Hashes dos vereditos do log, menos os que o proprio banco cancelou (falha ao gravar)."""
    out, cancelados = [], set()
    try:
        fh = open(log_path, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return out
    with fh:
        for line in fh:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            detail = e.get("detail") if isinstance(e, dict) else None
            if not (isinstance(detail, dict) and detail.get("hash")):
                continue
            if e.get("action") in _ACAO_NO_LOG.values():
                out.append(detail["hash"])
            elif e.get("action") == "veredito_cancelado":
                cancelados.add(detail["hash"])
    return [h for h in out if h not in cancelados]


def store_sink(store: AlertStore):
    """Sink do motor: grava cada alerta no banco. Falha no banco nunca derruba a deteccao."""
    def _sink(alert: Alert):
        try:
            store.add(alert)
        except Exception as exc:  # noqa: BLE001
            print(f"[mandacaru] erro gravando alerta no banco: {exc}", file=sys.stderr)
    return _sink
