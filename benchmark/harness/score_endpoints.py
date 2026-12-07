"""Score endpoint scanners: 3 verdicts per endpoint (pq_kex, qv_kex, qv_sig) vs labels/endpoints.jsonl.
pq_kex = a hybrid or pure post-quantum key exchange is accepted. qv_kex = a classic (quantum-vulnerable) key exchange
is accepted. qv_sig = the certificate / host key is RSA, ECDSA or EdDSA.
A tool's verdict is what its output states. If it gives no verdict for an endpoint it covers (error, no output,
field absent), the verdict is "missing" and counts as wrong. Endpoints of a protocol the tool does not support
(e.g. SSH for sslyze/testssl) are out of scope for that tool and reported as coverage.
  python3 harness/score_endpoints.py [run]
"""
import json, os, re, sys, glob, statistics as st, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "results", "raw")
PQ = re.compile(r"mlkem|ml-kem|kyber|sntrup", re.I)
LAB = {}
for l in open(os.path.join(ROOT, "labels", "endpoints.jsonl")):
    d = json.loads(l)
    LAB[d["port"]] = {"proto": d["proto"], "name": d["endpoint"],
                      "pq_kex": bool(d["hybrid_pq"] or any(PQ.search(k) for k in d["kex_offered"])),
                      "qv_kex": d["qv_kex"], "qv_sig": d["qv_sig"]}
TLS = [p for p, v in LAB.items() if v["proto"] == "tls"]


def sslyze(run):
    out = {}
    d = json.load(open(f"{RAW}/ep_sslyze/run{run}/out.json"))
    for s in d["server_scan_results"]:
        p = s["server_location"]["port"]
        sr = s.get("scan_result") or {}
        g = (sr.get("supported_groups") or {}).get("result")
        v = {}
        if g:
            v["pq_kex"] = bool(g.get("supports_post_quantum_key_exchange"))
            v["qv_kex"] = bool(g.get("supports_elliptic_curve_key_exchange") or g.get("supported_finite_field_dh_groups"))
        ci = (sr.get("certificate_info") or {}).get("result")
        if ci:
            leaf = ci["certificate_deployments"][0]["received_certificate_chain"][0]
            alg = (leaf.get("public_key") or {}).get("algorithm", "")
            v["qv_sig"] = bool(re.search(r"RSA|EllipticCurve|EC|Ed25519|Ed448", alg))
        out[p] = v
    return out


def testssl(run):
    out = {}
    for f in glob.glob(f"{RAW}/ep_testssl/run{run}/*.json"):
        p = int(os.path.basename(f)[:-5])
        d = json.load(open(f))
        ids = {}
        for r in d.get("scanResult", []):
            for k, v in r.items():
                if isinstance(v, list):
                    for x in v:
                        ids[x["id"]] = x["finding"]
        v = {}
        if "FS_KEMs" in ids:
            v["pq_kex"] = not ids["FS_KEMs"].lower().startswith("no ")
        if "FS_ECDHE_curves" in ids or "DH_groups" in ids:
            v["qv_kex"] = bool(ids.get("FS_ECDHE_curves", "").strip() or ids.get("DH_groups", "").strip())
        if "cert_keySize" in ids:
            v["qv_sig"] = bool(re.match(r"(RSA|EC|Ed)", ids["cert_keySize"]))
        out[p] = v
    return out


def qprobe(run):
    out = {}
    for f in glob.glob(f"{RAW}/ep_qprobe/run{run}/*.json"):
        p = int(os.path.basename(f)[:-5])
        try:
            d = json.load(open(f))
        except Exception:
            out[p] = {}; continue
        e = d["endpoints"][0]
        if e.get("tls", {}).get("error") or (e.get("tls") is None and e.get("ssh") is None):
            out[p] = {}; continue
        rules = {x["ruleId"] for x in d["findings"]}
        pos = " ".join(e.get("positives") or [])
        v = {"pq_kex": bool(re.search(r"PQC", pos)), "qv_kex": any("classical-kex" in r for r in rules)}
        if any("cert" in r or "hostkey" in r or "host-key" in r for r in rules) or e.get("tls", {}).get("certKeyType"):
            v["qv_sig"] = any("cert" in r or "hostkey" in r or "host-key" in r for r in rules)
        out[p] = v
    return out


def pqinv(run):
    d = json.load(open(f"{RAW}/ep_pqinv/run{run}/inventory.json"))
    out = collections.defaultdict(dict)
    failed = {int(n["target"].rsplit(":", 1)[1]) for n in d.get("notes", []) if n.get("probe") in ("tls", "ssh")}
    for f in d["findings"]:
        a = f["asset"]; loc = a.get("location", "")
        m = re.search(r":(\d+)$", loc)
        if not m:
            continue
        p = int(m.group(1)); u = a.get("usage"); st_ = f["classification"]["status"]; alg = a.get("algorithm", "")
        v = out[p]
        if u == "key-exchange":
            v.setdefault("pq_kex", False); v.setdefault("qv_kex", False)
            if PQ.search(alg):
                v["pq_kex"] = True
            else:
                v["qv_kex"] = True
        if u in ("certificate", "host-key"):
            v["qv_sig"] = v.get("qv_sig", False) or st_ == "at-risk"
    for p in failed:
        out.setdefault(p, {})
    return dict(out)


TOOLS = {"sslyze": (sslyze, "tls"), "testssl.sh": (testssl, "tls"), "qProbe": (qprobe, "both"), "pq-inventory": (pqinv, "both")}
KEYS = ("pq_kex", "qv_kex", "qv_sig")


def score(run):
    res = {}
    for name, (fn, scope) in TOOLS.items():
        try:
            out = fn(run)
        except FileNotFoundError:
            continue
        ports = TLS if scope == "tls" else list(LAB)
        ok = miss = wrong = 0; detail = {}
        for p in ports:
            v = out.get(p, {}); row = {}
            for k in KEYS:
                if k not in v:
                    miss += 1; row[k] = "missing"
                elif v[k] == LAB[p][k]:
                    ok += 1; row[k] = "ok"
                else:
                    wrong += 1; row[k] = f"wrong({v[k]})"
            detail[LAB[p]["name"]] = row
        n = 3 * len(ports)
        res[name] = {"endpoints": len(ports), "of": len(LAB), "correct": ok, "wrong": wrong, "missing": miss,
                     "accuracy": round(ok / n, 3), "detail": detail}
    return res


if __name__ == "__main__":
    run = sys.argv[1] if len(sys.argv) > 1 else "0"
    r = score(run)
    for k, v in r.items():
        print(f"{k:13} endpoints {v['endpoints']}/{v['of']}  accuracy {v['accuracy']:.3f}  ok {v['correct']} wrong {v['wrong']} missing {v['missing']}")
    if "-v" in sys.argv:
        for k, v in r.items():
            print("==", k)
            for e, row in v["detail"].items():
                bad = {a: b for a, b in row.items() if b != "ok"}
                if bad:
                    print("  ", e, bad)
