"""Score code-scanner outputs on a blind code set (rules: PROTOCOL.md, Amendment 1-2 matching).

  python3 harness/score_code_blind.py blind2 "sqan v2:sqan=results/raw/blind2/sqan_v2.jsonl" qscan=results/raw/blind2/qscan.json

Each argument is [label:]kind=path. Kinds: sqan (sqan -format jsonl output), qscan, pqinv, pqcensus, sarif, cbom (harness/adapters.py).
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import adapters as A
import score as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def labels(which):
    path = os.path.join(ROOT, "labels", which, f"code_{which}.jsonl")
    return [json.loads(l) for l in open(path) if l.strip()]


def findings(which, kind, path):
    prefix = f"corpus/{which}/"
    if kind == "sqan":
        return [{"file": prefix + d["file"], "line": d["line"], "algorithm": d["algorithm"]}
                for d in map(json.loads, filter(str.strip, open(path)))]
    A.PREFIX = prefix
    return A.convert(kind, path)


if __name__ == "__main__":
    which = sys.argv[1]
    L = labels(which)
    for arg in sys.argv[2:]:
        name, path = arg.split("=", 1)
        name, kind = name.split(":", 1) if ":" in name else (name, name)
        r = S.score(findings(which, kind, path), L)
        print(f"{name:16} P {r['precision']:.3f} R {r['recall']:.3f} F1 {r['f1']:.3f}  tp {r['tp']} fp {r['fp']} fn {r['fn']}  {dict(r['recall_by_kind'])}")
