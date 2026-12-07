"""Score all runs of all code tools; print the table (primary = exact family match; secondary = location only)."""
import sys, os, json, glob, statistics as st, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score as S, adapters as A
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = {"pqinv": ("pq-inventory", "pqinv", "inventory.json"), "pqcensus": ("PQCensus", "pqcensus", "quantumguard-inventory.json"),
         "qscan": ("qScan", "qscan", "out.json"), "cdxgen": ("cdxgen", "cbom", "bom.json")}
L = S.load_labels()
T = collections.defaultdict(list)
for l in open(os.path.join(ROOT, "results", "timing.jsonl")):
    d = json.loads(l); T[d["tool"]].append(d["seconds"])
rows = []
for key, (name, kind, fn) in TOOLS.items():
    runs = sorted(glob.glob(os.path.join(ROOT, "results", "raw", key, "run*", fn)))
    sc = [S.score(A.convert(kind, p), L) for p in runs]
    sc2 = [S.score(A.convert(kind, p), L, any_alg=True) for p in runs]
    same = len({json.dumps(x, sort_keys=True) for x in sc}) == 1
    r, r2 = sc[0], sc2[0]
    rows.append(dict(tool=name, runs=len(runs), identical_runs=same, precision=r["precision"], recall=r["recall"], f1=r["f1"],
                     loc_recall=r2["recall"], loc_f1=r2["f1"], tp=r["tp"], fp=r["fp"], neutral=r["neutral"],
                     deps=r["dependency_findings"], file_level=r["file_level_matches"], fallback=r["fallback_found"],
                     by_kind=r["recall_by_kind"], seconds_median=st.median(T[key]) if T[key] else None))
json.dump(rows, open(os.path.join(ROOT, "results", "code_scores.json"), "w"), indent=1)
print(f"{'tool':13}{'P':>7}{'R':>7}{'F1':>7}{'locR':>7}{'locF1':>7}{'FP':>5}{'deps':>6}{'sec':>8}  same3")
for x in rows:
    print(f"{x['tool']:13}{x['precision']:7.3f}{x['recall']:7.3f}{x['f1']:7.3f}{x['loc_recall']:7.3f}{x['loc_f1']:7.3f}{x['fp']:5}{x['deps']:6}{x['seconds_median']:8.2f}  {x['identical_runs']}")
print("labels: live QV =", rows[0] and S.score([], L)["labels_live_qv"])
for x in rows:
    print(x["tool"], x["by_kind"], "file-level", x["file_level"])
