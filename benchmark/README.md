# sqan benchmark

**A labeled benchmark for post-quantum cryptographic discovery tools.**

This benchmark measures how well tools find quantum-vulnerable cryptography (RSA, DSA, Diffie-Hellman, ECDH/ECDSA, EdDSA/X25519) in source code, config files, scripts, key files, infrastructure-as-code and live TLS/SSH endpoints. Every label, every raw tool output and every scoring script is in this folder, so any number below can be recomputed with one command.

It is the benchmark behind [sqan](../README.md). sqan was built by the same author as this benchmark, so the rules below are designed to keep that from biasing its scores. Other tools can be scored with it too (see [Score your own tool](#score-your-own-tool)).

## Datasets

| Set | Cases | Labels | Scored positives | Written by | Purpose |
|---|---|---|---|---|---|
| `code` (dev + held-out) | 70 | 200 | 137 | benchmark author | development and first comparison |
| `blind` | 43 | 207 | 132 | separate author | first blind test |
| `blind2` | 49 | 275 | 213 | separate author | second blind test (current code result) |
| `blind_iac` | 45 | 89 | 61 | separate author | infrastructure-as-code test |
| `endpoints` | 12 servers | 12 | 36 verdicts | benchmark author | live TLS/SSH scanners |

Code cases cover Python, JavaScript/TypeScript, Go, Java, Kotlin, C/C++, Rust, C#, PHP, Ruby and Swift, plus nginx, Apache, HAProxy, OpenSSH and OpenSSL configs, scripts, and PEM/DER key files. IaC cases cover Terraform (AWS, Azure, Google Cloud, `tls`), CloudFormation, Bicep/ARM, Kubernetes/Helm and Pulumi.

Each label marks one place where quantum-vulnerable crypto is used (`labels/`), with its algorithm, kind (`direct`, `wrapper`, `config`, `keyfile`, `runtime`, ...) and whether it is live code. Negative cases (post-quantum algorithms only, symmetric crypto only, or "RSA" in a comment or dead code) are labeled too, so false positives count.

## Method

The full rules, with every amendment dated, are in [PROTOCOL.md](PROTOCOL.md). In short:

- **Blind sets.** The `blind`, `blind2` and `blind_iac` cases were written by a separate author who did not see the scanner code. The scanner's author did not open them until the scanner was frozen and its commit hash was written into PROTOCOL.md.
- **Pass rules before results.** Each claim (for example "beats every other tool on F1") was written down before the run. Results stand either way.
- **One run per tool**, default settings, pinned versions ([harness/VERSIONS.md](harness/VERSIONS.md)).
- **Matching.** A finding counts as correct if it is in the same file, within 3 lines of a label, with the same algorithm family (code) or the same verdict (IaC). Each label is matched at most once.
- **False positives.** A finding on a negative or dead-code label, or in a file with no positive label, is a false positive. Extra findings near real crypto in files that do have labels (imports, type names) are counted separately as neutral, not as hits.
- **Disclosed deviations.** A scorer path bug fixed after the first IaC run (applied to all tools, no rule changed) and a decision not to rank general security scanners are recorded in PROTOCOL.md with dates.

## Results

### Code, configs and keys: `blind2` (213 positives)

| Tool | Version | Precision | Recall | F1 |
|---|---|---|---|---|
| sqan v2 | commit 50678f3 | 0.956 | 0.714 | **0.817** |
| sqan v1 | commit ced436f | 0.980 | 0.465 | 0.631 |
| qScan | 0.12.0 | 0.814 | 0.268 | 0.403 |
| pq-inventory | 081efcd | 0.893 | 0.117 | 0.207 |
| PQCensus | 535d56f | 0.885 | 0.108 | 0.192 |
| cdxgen | 13.9.0 | 0.600 | 0.014 | 0.028 |

Recall by kind of use, sqan v2 vs the best other tool:

| Kind | Positives | sqan v2 | qScan |
|---|---|---|---|
| config | 58 | 51 (88%) | 17 |
| direct API call | 39 | 29 (74%) | 19 |
| key file | 14 | 10 (71%) | 6 |
| call through a wrapper function | 88 | 58 (66%) | 13 |
| algorithm chosen at runtime | 14 | 4 (29%) | 2 |

sqan misses 61 of 213 uses. Most are wrapper calls several layers deep and algorithms picked at runtime. It reported 7 false positives.

### Infrastructure-as-code: `blind_iac` (61 positives)

| Tool | Version | Precision | Recall | F1 |
|---|---|---|---|---|
| sqan (IaC mode) | sqan commit e09b34c | 0.981 | 0.852 | **0.912** |
| qScan | 0.12.0 | 0.800 | 0.328 | 0.465 |
| PQCensus | 535d56f | 0.800 | 0.066 | 0.121 |
| pq-inventory | 081efcd | 1.000 | 0.049 | 0.094 |
| cdxgen | 13.9.0 | 0.000 | 0.000 | 0.000 |

| Where the value comes from | Positives | sqan |
|---|---|---|
| written in the resource | 33 | 32 |
| variable or `.tfvars` | 11 | 8 |
| provider default (setting left out) | 10 | 7 |
| override file | 5 | 3 |
| module | 2 | 2 |

cdxgen produced a valid CycloneDX BOM with no crypto components for IaC. General infrastructure scanners (Checkov, Trivy, KICS) are built for other jobs and are not ranked here. Checkov's raw output is kept in `results/raw/blind_iac/` for reference.

### Earlier sets

- `blind`: sqan v1 F1 0.735, qScan 0.479, pq-inventory 0.219, PQCensus 0.190, cdxgen 0.029.
- `code` held-out split: sqan v1 F1 0.957. This split shared authors and style with the development cases, and the drop to 0.735 on the first blind set shows it overstated accuracy. That is why every claim since uses blind sets.

### Endpoints (12 local TLS/SSH servers, 3 verdicts each)

| Tool | Servers covered | Accuracy |
|---|---|---|
| pq-inventory | 12/12 | 0.917 |
| sslyze 7.0.0 | 9/12 (TLS only) | 0.852 |
| testssl.sh 3.2 | 9/12 (TLS only) | 0.852 |
| qProbe 0.12.0 | 12/12 | 0.556 |

sqan does not scan endpoints.

## Reproduce

Recompute every blind-set score from the committed raw outputs (Python 3, no dependencies):

```sh
./harness/reproduce.sh
```

Run the tools yourself:

- Code scanners: install the pinned versions from `harness/VERSIONS.md`, then `harness/run_code.sh` and `python3 harness/score.py`.
- sqan: `sqan -format jsonl corpus/blind2` and `sqan iac -format jsonl corpus/blind_iac`, then the scorers above.
- Endpoints: `docker compose up` in `corpus/endpoints`, then `harness/run_endpoints.sh <run>` and `harness/score_endpoints.py <run>`.

## Score your own tool

Convert its output to JSONL, one finding per line, with the path relative to the corpus folder: `{"file": "<case>/<path>", "line": 12, "algorithm": "RSA"}`. Then run `python3 harness/score_code_blind.py blind2 mytool:sqan=<file>` (the `sqan` kind reads this format). SARIF and CycloneDX outputs are read directly with the `sarif` and `cbom` kinds.

## License

Benchmark (corpus, labels, harness, results, protocol): [CC BY 4.0](LICENSE-BENCHMARK-CC-BY-4.0.txt). Please cite the sqan benchmark when you use it. Third-party tools are not included and keep their own licenses.

The private keys and certificates in `corpus/` were generated for this benchmark, protect nothing, and must never be used on real systems.
