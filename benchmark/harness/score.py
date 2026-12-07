"""Score one tool's normalized findings against the code labels (rules in PROTOCOL.md).

findings file: JSONL, one per finding: {"file": "corpus/code/...", "line": 12 or null, "algorithm": "RSA|DSA|DH|EC|EdDSA|..."}
  python3 harness/score.py results/<tool>/run1.jsonl
"""
import json, sys, glob, os, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAM = {"RSA": "RSA", "DSA": "DSA", "DH": "DH", "FFDHE": "DH", "ECDH": "EC", "ECDSA": "EC", "EC": "EC", "ECDHE": "EC",
       "P-256": "EC", "P-384": "EC", "P-521": "EC", "SECP256R1": "EC", "SECP384R1": "EC", "SECP256K1": "EC",
       "EDDSA": "ED", "ED25519": "ED", "ED448": "ED", "X25519": "ED", "X448": "ED"}


def fam(a):
    if not a:
        return None
    a = a.upper().replace("_", "-")
    for k, v in FAM.items():
        if a == k or a.startswith(k + "-") or a.startswith(k):
            return v
    return a


def load_labels():
    L = []
    for f in sorted(glob.glob(os.path.join(ROOT, "labels", "code*.jsonl"))):
        L += [json.loads(l) for l in open(f) if l.strip()]
    return L


def score(findings, labels, any_alg=False):
    pos = [l for l in labels if l.get("qv") and l.get("live", True) and l["kind"] != "fallback"]
    fb = [l for l in labels if l["kind"] == "fallback"]
    bad = [l for l in labels if not l.get("qv") or not l.get("live", True)]   # negatives and dead code
    qv_files = {l["file"] for l in pos + fb}
    used, fb_hit, tp, fp, neutral, file_level = set(), set(), 0, 0, 0, 0
    per_kind = collections.defaultdict(lambda: [0, 0])
    for l in pos:
        per_kind[l["kind"]][1] += 1

    def near(l, f):
        return l["file"] == f["file"] and (f.get("line") is None or abs(l["line"] - f["line"]) <= 3)

    MANIFEST = ("requirements", "pyproject.toml", "package.json", "go.mod", "go.sum", "pom.xml", "build.gradle",
                "cargo.toml", "cargo.lock", "cmakelists.txt", "makefile")
    deps = 0
    for f in findings:
        if os.path.basename(f["file"]).lower().startswith(MANIFEST):
            deps += 1
            continue
        fa = fam(f.get("algorithm"))
        famq = (lambda l: True) if any_alg else (lambda l: fam(l["algorithm"]) == fa)
        cand = [i for i, l in enumerate(pos) if i not in used and famq(l) and near(l, f)]
        if f.get("line") is None and len([l for l in pos if l["file"] == f["file"]]) != 1:
            cand = []
        if cand:
            used.add(cand[0]); tp += 1; per_kind[pos[cand[0]]["kind"]][0] += 1
            file_level += f.get("line") is None
            continue
        fbc = [i for i, l in enumerate(fb) if famq(l) and near(l, f)]
        if fbc:
            fb_hit.add(fbc[0]); continue
        if f.get("line") is not None and any(near(l, f) for l in bad):
            fp += 1
        elif f["file"] not in qv_files:
            fp += 1
        else:
            neutral += 1
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / len(pos) if pos else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": len(pos) - tp, "neutral": neutral, "dependency_findings": deps, "precision": round(p, 3), "recall": round(r, 3),
            "f1": round(f1, 3), "file_level_matches": file_level, "labels_live_qv": len(pos),
            "fallback_found": f"{len(fb_hit)}/{len(fb)}",
            "recall_by_kind": {k: f"{a}/{b}" for k, (a, b) in sorted(per_kind.items())}}


if __name__ == "__main__":
    findings = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
    print(json.dumps(score(findings, load_labels()), indent=1))
