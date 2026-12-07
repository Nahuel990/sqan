"""Convert each tool's native output to normalized findings: {"file","line","algorithm"} (paths relative to benchmark/).
Only findings whose algorithm is a quantum-vulnerable family are kept (the tool pointed at QV crypto), plus
findings with an unknown algorithm (kept as algorithm "UNKNOWN": they can never match a label under the primary
rule, but count in the location-only secondary score).
"""
import json, os, re

PREFIX = "corpus/code/"
QV = re.compile(r"^(RSA|DSA|DH|FFDHE|ECDH|ECDSA|EC|ECC|P-?\d{3}|SECP|PRIME256|ED25519|ED448|EDDSA|X25519|X448|SM2|ELGAMAL)", re.I)
PQ = re.compile(r"MLKEM|ML-KEM|KYBER|ML-DSA|MLDSA|SLH|SPHINCS|DILITHIUM|FALCON|SNTRUP", re.I)


def norm_alg(a):
    if not a or str(a).lower() in ("unknown", "none", "null", ""):
        return "UNKNOWN"
    a = str(a)
    if PQ.search(a):
        return None                      # post-quantum or hybrid: not a QV finding
    a2 = a.upper().replace("_", "-")
    a2 = re.sub(r"^(ECDH|ECDSA)-?(P|SECP)", r"\1", a2)
    m = QV.match(a2)
    if not m:
        return None                      # AES, SHA, HMAC...
    t = m.group(1).upper()
    if t.startswith(("P-", "P2", "P3", "P5", "SECP", "PRIME", "ECC")) or t == "EC":
        return "EC"
    return {"FFDHE": "DH"}.get(t, t)


def rel(p):
    p = p.replace("\\", "/")
    if p.startswith("file://"):
        p = p[7:]
    if p.startswith("/app/"):
        p = p[5:]
    i = p.find(PREFIX)
    if i >= 0:
        return p[i:]
    return PREFIX + p.lstrip("./")


def out(file, line, alg):
    a = norm_alg(alg)
    return None if a is None else {"file": rel(file), "line": line, "algorithm": a}


def pqinv(d):
    for f in d["findings"]:
        a = f["asset"]
        if a.get("source") != "repo" or not a.get("path"):
            continue
        yield out(a["path"], a.get("line"), a.get("algorithm"))


def pqcensus(d):
    for a in d["assets"]:
        s = a.get("source") or {}
        if not s.get("path"):
            continue
        yield out(s["path"], (s.get("span") or {}).get("start_line"), a.get("algorithm"))


def qscan(d):
    for f in d["findings"]:
        l = f["location"]
        yield out(l["file"], l.get("line"), f.get("algorithm"))


def sarif(d):
    """Generic SARIF: algorithm taken from properties or guessed from the message text."""
    tok = re.compile(r"\b(RSA|DSA|ECDSA|ECDH|EdDSA|Ed25519|Ed448|X25519|X448|P-?256|P-?384|P-?521|secp\d+r1|DH|Diffie-Hellman)\b", re.I)
    for run in d.get("runs", []):
        for r in run.get("results", []):
            props = r.get("properties") or {}
            alg = props.get("algorithm")
            if not alg:
                m = tok.search(r.get("message", {}).get("text", ""))
                alg = m.group(1) if m else None
                if alg and alg.lower() == "diffie-hellman":
                    alg = "DH"
            for loc in r.get("locations", [])[:1]:
                pl = loc.get("physicalLocation", {})
                yield out(pl.get("artifactLocation", {}).get("uri", ""), pl.get("region", {}).get("startLine"), alg)


def cbom(d):
    """CycloneDX CBOM: cryptographic-asset components with occurrences."""
    for c in d.get("components", []):
        if c.get("type") != "cryptographic-asset":
            continue
        cp = c.get("cryptoProperties", {})
        alg = c.get("name")
        if cp.get("assetType") == "related-crypto-material" and not (QV.match(alg.upper()) or PQ.search(alg)):
            alg = "UNKNOWN"                  # key file without a stated algorithm
        occ = (c.get("evidence") or {}).get("occurrences") or []
        for o in occ:
            yield out(o.get("location", ""), o.get("line"), alg)


ADAPTERS = {"pqinv": pqinv, "pqcensus": pqcensus, "qscan": qscan, "sarif": sarif, "cbom": cbom}


def convert(kind, path):
    d = json.load(open(path))
    return [f for f in ADAPTERS[kind](d) if f]
