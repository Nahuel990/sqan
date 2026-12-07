"""Score a normalized findings file on one split only: python3 harness/score_split.py findings.jsonl dev|heldout [-v]"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score as S
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sp = json.load(open(os.path.join(ROOT, "labels", "split.json")))
which = sys.argv[2]
case = lambda path: path.split("/")[2] if path.startswith("corpus/code/") else None
L = [l for l in S.load_labels() if sp[l["case"]] == which]
F = [json.loads(x) for x in open(sys.argv[1]) if x.strip()]
F = [f for f in F if sp.get(case(f["file"])) == which]
r = S.score(F, L); r2 = S.score(F, L, any_alg=True)
print(json.dumps({k: r[k] for k in ("precision", "recall", "f1", "tp", "fp", "fn", "neutral", "fallback_found", "recall_by_kind")}), "| loc-only F1", r2["f1"])
if "-v" in sys.argv:
    pos = [l for l in L if l["qv"] and l.get("live", True) and l["kind"] != "fallback"]
    bad = [l for l in L if not l["qv"] or not l.get("live", True)]
    qvf = {l["file"] for l in pos}
    near = lambda l, f: l["file"] == f["file"] and abs(l["line"] - f["line"]) <= 3
    for l in pos:
        if not any(near(l, f) and S.fam(f["algorithm"]) == S.fam(l["algorithm"]) for f in F):
            print("MISS", l["file"][12:], l["line"], l["algorithm"], "|", open(os.path.join(ROOT, l["file"])).read().splitlines()[l["line"] - 1].strip()[:80])
    for f in F:
        if any(near(l, f) and S.fam(f["algorithm"]) == S.fam(l["algorithm"]) for l in pos):
            continue
        if any(near(l, f) for l in bad) or f["file"] not in qvf:
            print("FP  ", f["file"][12:], f["line"], f["algorithm"], "|", f.get("evidence", "")[:80])
