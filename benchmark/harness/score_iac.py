"""Score IaC findings against labels/blind_iac/iac_blind.jsonl (rules: PROTOCOL.md Amendment 5).
Written 2026-12-06 before any IaC scanner output existed and before the blind IaC labels were opened.

Normalized finding: {"file": path relative to corpus/blind_iac/, "line": int, "end": int (optional, resource range), "class": "qv"|"pq-hybrid-with-classic"}
Only findings with class qv or pq-hybrid-with-classic are scored; pq / not-applicable / unknown are inventory.
Match: same file, and label line within [line-3, (end or line)+3], and same class. Each label and each finding used once.
FP: matched-position finding with wrong class (also a miss), finding on a pq / not-applicable / live:false label line,
or a finding in a file with no positive label. Other findings in files with positive labels: neutral.
  python3 harness/score_iac.py <tool>=<findings.jsonl> ...
"""
import json, os, re, sys, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POS = ("qv", "pq-hybrid-with-classic")


def rel(p):
    p = p.replace("\\", "/")
    i = p.find("blind_iac/")
    if i >= 0:
        return p[i + len("blind_iac/"):]
    for pre in ("../../path/", "/path/", "/src/", "/app/", "./"):
        if p.startswith(pre):
            p = p[len(pre):]
    return p.lstrip("/")


def load_labels():
    L = [json.loads(l) for l in open(os.path.join(ROOT, "labels", "blind_iac", "iac_blind.jsonl")) if l.strip()]
    for l in L:
        f = rel(l["file"])
        # labels store the path relative to the case folder; tools report case/path
        l["file"] = f if f.startswith(l["case"] + "/") else l["case"] + "/" + f
    return L


def score(findings, labels):
    pos = [l for l in labels if l.get("live", True) and l["class"] in POS]
    bad = [l for l in labels if not l.get("live", True) or l["class"] not in POS]
    pos_files = {l["file"] for l in pos}
    used, tp, fp, neutral, wrong_class = set(), 0, 0, 0, 0
    by_kind = {}
    for l in pos:
        by_kind.setdefault(l.get("kind", "?"), [0, 0])[1] += 1

    def near(l, f):
        lo, hi = f["line"] - 3, f.get("end", f["line"]) + 3
        return l["file"] == f["file"] and lo <= l["line"] <= hi

    for f in findings:
        if f.get("class") not in POS or f.get("line") is None:
            continue
        cand = [i for i, l in enumerate(pos) if i not in used and near(l, f) and l["class"] == f["class"]]
        if cand:
            # closest label line first
            i = min(cand, key=lambda i: abs(pos[i]["line"] - f["line"]))
            used.add(i); tp += 1; by_kind[pos[i].get("kind", "?")][0] += 1
            continue
        if any(near(l, f) for i, l in enumerate(pos) if i not in used):
            fp += 1; wrong_class += 1
        elif any(near(l, f) for l in bad):
            fp += 1
        elif f["file"] not in pos_files:
            fp += 1
        else:
            neutral += 1
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / len(pos) if pos else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3), "tp": tp, "fp": fp,
            "fn": len(pos) - tp, "wrong_class": wrong_class, "neutral": neutral, "positives": len(pos),
            "recall_by_kind": {k: f"{a}/{b}" for k, (a, b) in sorted(by_kind.items())}}


# ---- adapters (fixed before any tool was run on the blind set) ----
# Existing IaC scanners have no hybrid class: a crypto-related failed check = class "qv".
CRYPTO_IDS = {"CKV_AWS_103", "CKV2_AWS_74", "CKV_AWS_174", "CKV_AWS_206", "CKV_AZURE_218", "CKV_GCP_4",
              "AWS-0047", "AWS-0013", "AWS-0005", "AWS-0112", "GCP-0039", "GCP-0012",
              "4a800e14", "126c1788", "00e5e55e", "14a457f0", "4e1cc5d3", "874d68a3"}
CRYPTO_TEXT = re.compile(r"\b(ssl|tls|cipher|rsa|ecdsa|ecc|elliptic|key (algorithm|type|spec|size)|curve|ssh key|security policy|quantum)\b", re.I)


def crypto(rule_id, text):
    return rule_id in CRYPTO_IDS or rule_id[:8] in CRYPTO_IDS or bool(CRYPTO_TEXT.search(text or ""))


def checkov(path):
    d = json.load(open(path)); d = d if isinstance(d, list) else [d]
    for r in d:
        for f in (r.get("results") or {}).get("failed_checks", []):
            if crypto(f["check_id"], f.get("check_name")):
                lo, hi = f["file_line_range"]
                yield {"file": rel(f["file_path"]), "line": lo, "end": hi, "class": "qv"}


def trivy(path):
    d = json.load(open(path))
    for r in d.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            if crypto(m["ID"], m.get("Title", "") + " " + m.get("Description", "")):
                cm = m.get("CauseMetadata") or {}
                if cm.get("StartLine"):
                    yield {"file": rel(r["Target"]), "line": cm["StartLine"], "end": cm.get("EndLine") or cm["StartLine"], "class": "qv"}


def kics(path):
    d = json.load(open(path))
    for q in d.get("queries", []):
        if crypto(q["query_id"], q.get("query_name", "") + " " + q.get("description", "")):
            for f in q.get("files", []):
                yield {"file": rel(f["file_name"]), "line": f["line"], "class": "qv"}


def sqan(path):
    for l in open(path):
        if l.strip():
            d = json.loads(l)
            yield {"file": rel(d["file"]), "line": d["line"], "class": d["class"]}


def code_scanner(kind, path):
    """Code-scanner adapters (qScan, pq-inventory, PQCensus, cdxgen): a QV algorithm finding = class qv."""
    sys.path.insert(0, os.path.join(ROOT, "harness"))
    import adapters as A
    A.PREFIX = "corpus/blind_iac/"
    for f in A.convert(kind, path):
        if f.get("algorithm") and f["algorithm"] != "UNKNOWN" and f.get("line"):
            yield {"file": rel(f["file"]), "line": f["line"], "class": "qv"}


ADAPT = {"checkov": checkov, "trivy": trivy, "kics": kics, "sqan": sqan}

if __name__ == "__main__":
    L = load_labels()
    for arg in sys.argv[1:]:
        name, path = arg.split("=", 1)
        if name in ADAPT:
            F = list(ADAPT[name](path))
        else:
            F = list(code_scanner(name, path))
        r = score(F, L)
        print(f"{name:13} P {r['precision']:.3f} R {r['recall']:.3f} F1 {r['f1']:.3f}  tp {r['tp']} fp {r['fp']} (wrong class {r['wrong_class']}) fn {r['fn']} neutral {r['neutral']}  {r['recall_by_kind']}")
