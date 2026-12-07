# Licenses in this folder

| Part | License |
|---|---|
| Benchmark: `corpus/`, `labels/`, `harness/`, `results/`, `PROTOCOL.md` | Creative Commons Attribution 4.0 International (`LICENSE-BENCHMARK-CC-BY-4.0.txt`). Cite the benchmark when you use it. |
| Third-party tools run by the harness (testssl.sh, sslyze, cdxgen, qScan, PQCensus, pq-inventory, Checkov) | Not included; each keeps its own license. They are downloaded at pinned versions by the harness. |

All private keys and certificates under `corpus/` were generated for this benchmark, protect nothing, and must never be used for real systems.

sqan itself (everything outside `benchmark/`) is under PolyForm Shield 1.0.0, see `../LICENSE.md`.
