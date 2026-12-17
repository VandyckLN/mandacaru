"""Analise estatica de arquivos: regras YARA + heuristicas de ofuscacao.

Malware gerado por LLM muda a cada geracao, entao hash/assinatura exata
envelhece rapido. As heuristicas aqui olham para *tecnicas* (ofuscar,
decodificar e executar) em vez de bytes especificos.
"""
from __future__ import annotations

import fnmatch
import math
import os
import re
import sys
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable, Iterator

import yara

from ..config import ConfigError
from ..events import Alert, Severity
from ..ml.alerts import shadow_record, verdict_alert

if TYPE_CHECKING:
    from ..ml import Classifier

MAX_BYTES = 8 * 1024 * 1024          # nao le arquivos gigantes inteiros
SCRIPT_EXT = {".py", ".ps1", ".psm1", ".js", ".mjs", ".vbs", ".sh", ".bash", ".bat", ".cmd", ".php", ".rb", ".pl"}
_SEV = {s.name: s for s in Severity}
# texto, documentacao e log: descrevem tecnicas (agentes de pentest, transcricoes,
# changelogs) sem executa-las, entao regras de tecnica valem no maximo MEDIUM.
# Bancos SQLite (.db) guardam o mesmo tipo de texto, como o historico de sessoes de IA
TEXT_EXT = frozenset({".md", ".markdown", ".txt", ".jsonl", ".log", ".rst", ".yaml", ".yml",
                      ".db", ".sqlite", ".sqlite3"})
_REBAIXA_EXT = {"technique": TEXT_EXT, "note": TEXT_EXT - {".txt"}}
# em binario de dados (cache do navegador, ModuleAnalysisCache do PowerShell) o texto
# e so uma lista de nomes ou uma resposta HTTP guardada: nada ali roda, entao vale LOW
_REBAIXA_BIN = {"technique", "note", "injection"}


def _binario_de_dados(path: Path, data: bytes) -> bool:
    """Sem extensao, com NUL no comeco e sem cabecalho de executavel (PE/ELF)."""
    return not path.suffix and b"\0" in data[:4096] and not data.startswith((b"MZ", b"\x7fELF"))


def _texto_sem_extensao(path: Path, data: bytes, executavel: bool | None) -> bool:
    """Sem extensao, sem NUL, sem shebang e sem cabecalho PE/ELF: backup do file-history, `nodeids` do pytest.

    `executavel` vem do fstat do arquivo lido (scan_file): com bit de execucao ele roda como script.
    None (bytes soltos, reanalise da quarentena) nao diz nada dos bytes: tambem nao conta.
    """
    return (executavel is False and not path.suffix and b"\0" not in data[:4096]
            and not data.startswith((b"MZ", b"\x7fELF")) and not data.lstrip(b"\xef\xbb\xbf").startswith(b"#!"))


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def load_rules(extra_dirs: Iterable[str | os.PathLike] = ()) -> yara.Rules:
    files: dict[str, str] = {}
    base = resources.files("mandacaru") / "rules" / "yara"
    for f in base.iterdir():
        if f.name.endswith(".yar"):
            files[f"base_{f.name}"] = str(f)
    for d in extra_dirs:
        for p in Path(d).glob("*.yar"):
            files[f"user_{p.name}"] = str(p)
    try:
        return yara.compile(filepaths=files)
    except yara.Error as exc:  # a mensagem do YARA ja traz arquivo e linha
        raise ConfigError(f"regra YARA invalida: {exc}") from exc


# --- heuristicas de ofuscacao para scripts ----------------------------------
_B64_BLOB = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")
_HEX_BLOB = re.compile(rb"(?:\\x[0-9a-fA-F]{2}){40,}")
_CHR_CHAIN = re.compile(rb"(?:chr\(\d+\)\s*\+\s*){15,}|(?:\[char\]\s*\d+\s*\+\s*){15,}", re.I)
_DECODE = re.compile(rb"(b64decode|atob\(|FromBase64String|decompress|fromhex|unescape\(|fromCharCode|\[char\])", re.I)
# "Function(" so com F maiuscula: com re.I casava todo `function(` de JS comum;
# `.exec(` (RegExp do JS) e `execCommand` nao executam codigo
_DYN_EXEC = re.compile(rb"(?<!\.)\b(exec\b|eval|iex|invoke-expression|(?-i:Function)\(|setTimeout\(\s*['\"])", re.I)
# imagem/fonte embutida em JS/CSS minificado e base64 legitimo; data:text/javascript nao entra
_DATA_URI_MEDIA = re.compile(rb"data:(?:image|font|audio|video)/[\w.+-]+;base64,[A-Za-z0-9+/]*={0,2}", re.I)


def script_heuristics(path: Path, data: bytes) -> list[Alert]:
    alerts: list[Alert] = []
    if path.suffix.lower() not in SCRIPT_EXT:
        return alerts
    size = len(data)
    data = _DATA_URI_MEDIA.sub(b"", data)
    reasons: list[str] = []
    score = 0
    encoded = 0
    if _B64_BLOB.search(data):
        reasons.append("blob base64 longo")
        score += 2
        encoded += 1
    if _HEX_BLOB.search(data):
        reasons.append("bytes em \\x hex")
        score += 2
        encoded += 1
    if _CHR_CHAIN.search(data):
        reasons.append("cadeia de chr()/[char]")
        score += 2
        encoded += 1
    lines = data.splitlines() or [b""]
    longest = max(len(line) for line in lines)
    if longest > 1500:
        reasons.append(f"linha com {longest} caracteres")
        score += 1
    ent = shannon_entropy(data[:65536])
    if ent > 5.6:
        reasons.append(f"entropia {ent:.2f}")
        score += 1
    if _DYN_EXEC.search(data):
        reasons.append("execucao dinamica de codigo")
        score += 1
    if _DECODE.search(data):
        reasons.append("funcao de decodificacao")
        score += 1
    # so alerta com conteudo codificado + decodificacao + execucao dinamica:
    # codigo minificado comum tem linhas longas e eval, mas nao os tres juntos
    if encoded and score >= 4 and _DECODE.search(data) and _DYN_EXEC.search(data):
        sev = Severity.HIGH if score >= 5 else Severity.MEDIUM
        if size > 256 * 1024:
            # bundles grandes (webpack/vite) embutem base64 legitimo; rebaixa
            sev = Severity.LOW
            reasons.append("arquivo grande (provavel bundle): severidade rebaixada")
        alerts.append(Alert(
            rule="heur.obfuscated_script", severity=sev,
            summary=f"Script ofuscado que executa codigo dinamico: {path.name}",
            evidence={"path": str(path), "score": score, "reasons": reasons},
            mitre=["T1027", "T1059"],
        ))
    return alerts


class StaticScanner:
    def __init__(self, extra_rule_dirs: Iterable[str] = (), exclude: Iterable[str] = (),
                 classifier: Classifier | None = None, shadow_sink: Callable[[dict], None] | None = None):
        self.rules = load_rules(extra_rule_dirs)
        self.exclude = tuple(exclude)
        self.classifier = classifier
        self.shadow_sink = shadow_sink

    def is_excluded(self, path: str | os.PathLike) -> bool:
        """Compara o caminho absoluto com cada glob (`*` atravessa `/`)."""
        if not self.exclude:
            return False
        full = Path(os.path.abspath(path))
        # o arquivo ou qualquer pasta acima dele: excluir "/srv/backups" cobre tudo la dentro
        candidates = [str(full), *(str(p) for p in full.parents)]
        return any(fnmatch.fnmatchcase(c, pat.rstrip("/") or "/") for c in candidates for pat in self.exclude)

    def scan_bytes(self, path: Path, data: bytes, executavel: bool | None = None) -> list[Alert]:
        alerts: list[Alert] = []
        ext = ".md" if _texto_sem_extensao(path, data, executavel) else path.suffix.lower()
        binario = _binario_de_dados(path, data)
        for m in self.rules.match(data=data):
            meta = m.meta or {}
            sev = _SEV.get(str(meta.get("severity", "MEDIUM")).upper(), Severity.MEDIUM)
            evidence = {"path": str(path), "strings": sorted({s.identifier for s in m.strings})}
            categoria = str(meta.get("category", ""))
            if sev > Severity.MEDIUM and ext in _REBAIXA_EXT.get(categoria, ()):
                evidence["severidade_original"] = sev.name
                evidence["rebaixado"] = "arquivo de texto/documentacao: descreve a tecnica, nao a executa"
                sev = Severity.MEDIUM
            elif sev > Severity.LOW and binario and categoria in _REBAIXA_BIN:
                evidence["severidade_original"] = sev.name
                evidence["rebaixado"] = ("arquivo binario de dados (cache), nao script nem executavel: "
                                         "o texto nele nao roda")
                sev = Severity.LOW
            alerts.append(Alert(
                rule=f"yara.{m.rule}",
                severity=sev,
                summary=f"{meta.get('description', m.rule)}: {path.name}",
                evidence=evidence,
                mitre=[t for t in str(meta.get("mitre", "")).split(",") if t],
            ))
        alerts += script_heuristics(path, data)
        if self.classifier is not None and len(data) < MAX_BYTES:
            alerts += self._ml(path, data, alerts)
        return alerts

    def _ml(self, path: Path, data: bytes, rule_alerts: list[Alert]) -> list[Alert]:
        """O classificador so acrescenta alertas; um erro nele nunca afeta as regras."""
        try:
            v = self.classifier.score(data, path=str(path), rule_alerts=rule_alerts)
            if v is None:
                return []
            if self.classifier.mode == "shadow":
                if v.band != "baixo" and self.shadow_sink is not None:
                    self.shadow_sink(shadow_record(v, path))
                return []
            alert = verdict_alert(v, path)
        except Exception as exc:  # noqa: BLE001
            print(f"[mandacaru] aviso: classificador de IA falhou em {path.name}: {exc}", file=sys.stderr)
            return []
        return [alert] if alert is not None else []

    def scan_file(self, path: str | os.PathLike) -> list[Alert]:
        p = Path(path)
        if self.is_excluded(p):
            return []
        try:
            if not p.is_file() or p.is_symlink():
                return []
            with p.open("rb") as fh:
                data = fh.read(MAX_BYTES)
                # no Windows o stat so marca execucao por extensao (.exe/.bat): sem extensao da False
                executavel = bool(os.fstat(fh.fileno()).st_mode & 0o111)
        except (PermissionError, OSError):
            return []
        return self.scan_bytes(p, data, executavel)

    def scan_tree(self, root: str | os.PathLike, parar: Callable[[], bool] | None = None) -> Iterator[Alert]:
        """`parar`, se dado, e consultado antes de cada arquivo: devolvendo True, a varredura termina ali."""
        root = Path(root)
        if root.is_file():
            if not (parar and parar()):
                yield from self.scan_file(root)
            return
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__", ".venv"}
                           and not self.is_excluded(Path(dirpath) / d)]
            for fn in filenames:
                if parar and parar():
                    return
                yield from self.scan_file(Path(dirpath) / fn)
