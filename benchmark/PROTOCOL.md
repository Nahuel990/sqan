# Benchmark protocol (written 2026-12-05, before any tool was run)

Naming note (2026-12-07): the scanner under test was called qvscan until 2026-12-07 and is now called sqan (github.com/Nahuel990/sqan). The name was replaced throughout this file on that date; no rule, number or date was changed. The benchmark was developed in a separate repository (pqbench) and moved into the sqan repository under `benchmark/` on 2026-12-07; paths in this file are relative to `benchmark/`. Commits ced436f and 50678f3 are commits of that earlier repository (the first, Go version of the scanner); e09b34c is a commit of the sqan repository. The split salt "pqbench-split-v1" below is a fixed input string and keeps the old name.

Goal: a public labeled benchmark that measures how well post-quantum readiness scanners find quantum-vulnerable crypto, in code, config, dependencies and live endpoints. Then score every existing tool on it, and later our own.

## What counts as a finding
Quantum-vulnerable (QV) = RSA, DSA, DH/FFDHE, ECDH, ECDSA, EdDSA (Ed25519/Ed448), X25519/X448 used alone. Not QV: ML-KEM, ML-DSA, SLH-DSA, hybrid groups (X25519MLKEM768 etc.), AES, ChaCha20, SHA-2/3, HMAC.
A label is one place where QV crypto is used: a call, a config directive, a key/cert file, a dependency that does it.

## Code labels: `labels/code.jsonl`, one JSON per line
{"case": "py_rsa_direct", "file": "corpus/code/py_rsa_direct/app.py", "line": 12, "algorithm": "RSA", "use": "signature|kex|encryption|keygen", "qv": true, "kind": "direct|wrapper|config|dependency|runtime|keyfile|dead", "live": true, "note": "..."}
- `live: false` = dead code / test-only / commented / string in docs. A tool that reports it is a false positive in the main score.
- Negative cases (no QV crypto, e.g. only AES or ML-KEM, or the word "RSA" in a comment) have `"algorithm": null, "qv": false` and one line per trap.

## Endpoint labels: `labels/endpoints.jsonl`
{"endpoint": "tls-classic", "proto": "tls|ssh", "port": 8443, "kex_offered": ["X25519","secp256r1"], "hybrid_pq": false, "cert_sig": "ECDSA-P256", "qv_kex": true, "qv_sig": true}

## Matching (code)
A tool finding matches a label if: same file, line within +-3 (or the tool reports file only and the case has one label in that file, counted separately as "file-level"), and algorithm family equal (RSA, DSA, DH, EC (ECDH/ECDSA), EdDSA/X25519). Each label matched at most once.

## Metrics (primary first)
1. PRIMARY: recall and precision on live QV labels, F1, per tool, micro-averaged over all code cases.
2. Breakdown by `kind` and by language.
3. Endpoints: accuracy of hybrid_pq / qv_kex / qv_sig verdict per endpoint.
4. Speed: wall time per tool on the whole corpus, median of 3 runs, same machine (Apple M-series Mac, Docker), versions pinned.
Every tool: 3 runs, pinned version/image digest, exact command recorded in `harness/`.

## Rules
- Corpus code is written for this benchmark (original, small, realistic). No copied project code.
- Labels written together with the code, by the author of the case, then checked by a second pass before any tool runs.
- Tools are run with their documented default settings, plus one "best effort" config if the docs suggest one. Both reported.
- Results stand either way. A tool we build later is scored on a held-out part of the corpus it was not developed on.

## Amendment 1 (2026-12-05, after corpus written, before any tool was run)
Fixes differences between the three corpus authors.
- One label per algorithm family per line (a line "X25519, P-256" has an EdDSA/X25519 label and an EC label).
- Any line that names or invokes QV crypto in code that runs can carry a label (constants, call sites, primitives). Wrappers may have several labels; each is scored on its own.
- Hybrid with classic fallback (e.g. "X25519MLKEM768:X25519"): the classic member gets a label with kind "fallback". Fallback labels are NOT in the primary score; reported separately. Endpoints: report hybrid_pq and qv_kex (classic accepted) separately, as labeled.
- Precision: a finding counts as a false positive only if it lands on a labeled non-QV or dead line (+-3), or in a file with no live QV label. Findings on unlabeled lines inside files that do have live QV labels (imports, type names, comments, manifest lines) are "neutral": not TP, not FP, counted and reported.
- Negative-case labels use kind "direct"/"config" with qv false; that is fine.

## Amendment 2 (2026-12-05, after a first single run of 3 tools, disclosed)
The scorer did not implement Amendment 1 as written: findings on dependency manifest lines counted as false positives when the manifest had no label. Fixed: any finding in a dependency manifest or build file (requirements*.txt, pyproject.toml, package.json, go.mod, go.sum, pom.xml, build.gradle, Cargo.toml, Cargo.lock, CMakeLists.txt, Makefile) is neutral and reported as "dependency findings". No label was changed because of tool results.

## Amendment 3 (2026-12-06, before any code of our own scanner was written)
Split for our own tool: `labels/split.json`, cases per language prefix sorted by sha256("pqbench-split-v1:"+case), alternating dev / heldout. Our scanner may be developed and debugged only on dev cases (files and labels). Its reported score is on heldout cases only, run once after development is frozen (git commit recorded first). Existing tools are reported on all cases and also on heldout only, for a like-for-like comparison.
PRE-REGISTERED claim for our scanner: it is "better" only if its heldout F1 (primary rule) beats every existing tool's heldout F1. Otherwise we report it as not better.

## Amendment 4 (2026-12-06, before any code of our own scanner was written)
Disclosure: while checking the scorer I printed tool false positives and labels that all tools missed, which included lines from heldout cases. So the heldout split is not fully blind to me.
Fix: a separate agent writes a BLIND set (`corpus/blind/`, `labels/blind/`), told not to read the existing corpus. I do not open those files until our scanner is frozen (commit hash recorded). The PRE-REGISTERED claim (Amendment 3) is evaluated on the BLIND set as primary and on heldout as secondary: "better" only if our blind-set F1 beats every existing tool's blind-set F1.
- sqan frozen at commit ced436f9b3b58b92749c013006eb056deaeb845d (2026-12-06), before heldout and blind evaluation.

## Result of the pre-registered claim (2026-12-06)
Blind set (43 cases, 132 live QV labels), sqan frozen at ced436f, each tool run once:
sqan F1 0.735 (P 0.952, R 0.598); qScan 0.479; pq-inventory 0.219; PQCensus 0.190; cdxgen 0.029.
Verdict: PASS (sqan blind F1 beats every existing tool). Note: F1 fell from 0.957 (heldout) to 0.735 (blind): the heldout split shared authors and style with dev, so it overstated our accuracy. Blind recall is 0.60; wrappers 1/9, runtime 2/7, direct 37/63 are the weak spots.
pq-inventory produced no output in the first blind run with --quiet; rerun once without --quiet, which produced output (cause unknown).
From here on the blind set is OPEN (I will read it to improve sqan). Any further accuracy claim needs a new blind set (blind-2).

## sqan v2 (2026-12-06)
Changes made after opening the blind set: example-path bug fix, interprocedural wrapper call sites, cipher-suite names, ssl_dhparam, YAML lists, .env / Terraform variable / quoted-key resolution, config references to key files, more C#/Ruby/Go/OpenSSL/rcgen APIs, log/exception and equality-literal filters.
Frozen at commit 50678f3ede1748ba08de7fdb120a56a5d087fab4 before blind-2 is opened. PRE-REGISTERED: v2 is "better than the existing tools" on blind-2 only if its blind-2 F1 beats every existing tool's blind-2 F1. v2 "improved over v1" only if v2 blind-2 F1 > v1 (ced436f) blind-2 F1.
Known labeling difference: dev/heldout labels mostly mark the primitive line only; blind labels also mark wrapper call sites and config references to key files. Unlabeled call-site findings count as false positives on dev/heldout.

## Result on blind-2 (2026-12-06, each tool run once, sqan v1 = ced436f, v2 = 50678f3)
Blind-2: 49 cases, 213 live QV labels (separate author, not opened before this run).
F1: sqan v2 0.817 (P 0.956, R 0.714); sqan v1 0.631; qScan 0.403; pq-inventory 0.207; PQCensus 0.192; cdxgen 0.028.
Verdicts: v2 better than every existing tool: PASS. v2 improved over v1: PASS (0.817 vs 0.631).
Weak spots of v2: runtime 4/14, wrapper 58/88, direct 29/39. Blind-2 is now OPEN.

## Amendment 5: infrastructure-as-code (2026-12-06, before any IaC scanner code and before the blind IaC set is opened)
Scope decision (user): no live cloud accounts or credentials; scan IaC files only.
Blind set: `corpus/blind_iac/`, `labels/blind_iac/iac_blind.jsonl`, written by a separate agent that did not see scanner code. Not opened by the scanner author until the IaC scanner is frozen (commit hash recorded here first).
Positives: live labels with class `qv` or `pq-hybrid-with-classic`. A finding matches a label if same file, line within +-3, and same class. Each label matched once.
False positives: a finding on a label with class `pq` or `not-applicable`, on a `live: false` label, or reported with the wrong class (counted as FP plus a miss). Findings in files with no positive label: FP. Other unlabeled lines in files with positive labels: neutral.
Tools: sqan IaC mode (frozen), Checkov, Trivy (misconfig), KICS, plus qScan, pq-inventory, PQCensus, cdxgen, each with default settings, pinned versions, run once. Their findings count only if they name a key algorithm, a TLS/SSH policy or curve as the problem (class mapped from the finding text: a classic-only/weak policy or RSA/EC key = qv; they have no hybrid class).
PRE-REGISTERED: sqan IaC is "better than existing tools" only if its F1 beats every other tool's F1. It is "production ready" only if precision >= 0.90 and recall >= 0.80 on this set. Both reported either way.
- Clarification (2026-12-06, same day, before any IaC code): findings a tool marks `unknown` (docs do not state the answer) are informational and excluded from scoring. Mode: sqan IaC runs as `sqan iac <dir>`; the default code scan stays byte-identical to v2 so earlier results remain valid.
- Scorer harness/score_iac.py and its adapters fixed 2026-12-06 before any tool ran on the blind IaC set: resource-range findings match if the label line is inside the range +-3; only findings classed qv or pq-hybrid-with-classic are scored; existing IaC tools count only crypto-related checks (rule ID list + title regex in the file). Tool versions: harness/VERSIONS.md.
- sqan IaC frozen at sqan repository commit e09b34c2e0da0f7f921ba9291fbae44fa0129fe5 (2026-12-06), before the blind IaC set is opened or any tool is run on it.
- Scorer fix (disclosed): the first scoring gave every tool 0 because labels store paths relative to the case folder (separate "case" field) while tools report case/path. Fixed in load_labels by joining case + file; no matching rule changed; applied equally to all tools; tool outputs were not rerun.
- Partial result on the blind IaC set (61 positives; each tool run once; Docker tools Trivy, KICS, cdxgen not yet run because Docker was stopped on the user's machine):
  sqan iac (e09b34c) P 0.981 R 0.852 F1 0.912 (direct 32/33, variable 8/11, default 7/10, override 3/5, module 2/2); qScan 0.465; Checkov 3.4.6 0.147; PQCensus 0.121; pq-inventory 0.094.
  "Production ready" rule (P >= 0.90 and R >= 0.80): PASS. "Better than existing tools": PASS against the 4 tools run so far; final verdict waits for Trivy, KICS, cdxgen.
- User decision (2026-12-06, after the partial result): we make NO claim of being better than general security scanners (Checkov, Trivy, KICS, Terrascan). They are built for other jobs (CVEs, general misconfiguration) and a ranking would confuse readers. The "better" comparison is limited to post-quantum / crypto-inventory tools (qScan, pq-inventory, PQCensus, cdxgen). The Checkov run already done stays in results/raw for transparency but is not presented as a ranking; Trivy and KICS are not run. Disclosed as a change to the pre-registered tool list made after seeing partial results.
## Result on the blind IaC set (2026-12-06, each tool run once, sqan IaC = sqan e09b34c)
61 positives (live qv or pq-hybrid-with-classic labels) in 45 cases.
F1: sqan iac 0.912 (P 0.981, R 0.852); qScan 0.465 (P 0.800, R 0.328); PQCensus 0.121; pq-inventory 0.094; cdxgen 13.9.0 0.000 (valid CycloneDX 1.7 BOM with 0 components: it reports no crypto assets from IaC).
Verdicts: "better than existing post-quantum / crypto-inventory tools": PASS. "Production ready" (P >= 0.90, R >= 0.80): PASS.
sqan misses: variables 3/11, defaults 3/10, overrides 2/5, direct 1/33. Blind IaC set is now OPEN.
