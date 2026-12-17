"""Valida as regras YARA de familia (meta `family`) contra o corpus, antes de ligar `auto_contain`.

Uma regra que contem sozinha nao pode acertar nenhum legitimo. Le cada amostra so em memoria (Corpus.read) e
imprime so numeros, nomes de regra/familia e prefixos de hash. Sai com 1 se uma regra com `auto_contain` acertar
um legitimo.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

from mandacaru.detectors.static import load_rules
from tools.treino.corpus import Corpus


def validar(corpus: Corpus) -> dict[str, dict]:
    rules = load_rules()
    rel: dict[str, dict] = defaultdict(lambda: {"familias": Counter(), "legitimos": [], "auto": False})
    for regra in rules:  # regra de familia que nao acerta nada tambem aparece no relatorio
        if (regra.meta or {}).get("family"):
            rel[regra.identifier]["auto"] = regra.meta.get("auto_contain") in (True, "true")
    totais = Counter()
    for e in corpus.entries():
        data = corpus.read(e)
        if data is None:
            continue
        totais[e.label] += 1
        for m in rules.match(data=data):
            meta = m.meta or {}
            if not meta.get("family"):
                continue
            r = rel[m.rule]
            if e.label == 1:
                r["familias"][e.family] += 1
            else:
                r["legitimos"].append(e.sha256)
    return {"totais": dict(totais), "regras": dict(rel)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m tools.treino.validar_regras", description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", required=True, type=Path)
    args = ap.parse_args(argv)
    res = validar(Corpus(args.corpus))
    print(f"amostras lidas: maliciosas={res['totais'].get(1, 0)} legitimas={res['totais'].get(0, 0)}")
    falhou = False
    for nome, r in sorted(res["regras"].items()):
        fams = ", ".join(f"{f}={n}" for f, n in r["familias"].most_common(8)) or "nenhuma"
        print(f"{nome}: auto_contain={r['auto']} maliciosas[{fams}] legitimos={len(r['legitimos'])}")
        for sha in r["legitimos"][:20]:
            print(f"  legitimo: {sha[:16]}")
        falhou |= r["auto"] and bool(r["legitimos"])
    if falhou:
        print("FALHOU: regra com auto_contain acertou legitimo", file=sys.stderr)
    return 1 if falhou else 0


if __name__ == "__main__":
    sys.exit(main())
