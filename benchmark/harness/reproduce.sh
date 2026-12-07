#!/bin/sh
# Recompute every blind-set score from the raw tool outputs committed in results/raw/.
set -e
cd "$(dirname "$0")/.."
echo "== Code, blind-2 (49 cases, 213 positives)"
R=results/raw/blind2
python3 harness/score_code_blind.py blind2 "sqan v2 50678f3:sqan=$R/sqan_v2.jsonl" "sqan v1 ced436f:sqan=$R/sqan_v1.jsonl" \
  "qScan:qscan=$R/qscan.json" "pq-inventory:pqinv=$R/pqinv/inventory.json" \
  "PQCensus:pqcensus=$R/pqcensus/quantumguard-inventory.json" "cdxgen:cbom=$R/cdxgen.json"
echo "== Code, blind-1 (43 cases, 132 positives)"
R=results/raw/blind
python3 harness/score_code_blind.py blind "sqan v1 ced436f:sqan=$R/sqan.jsonl" \
  "qScan:qscan=$R/qscan.json" "pq-inventory:pqinv=$R/pqinv/inventory.json" \
  "PQCensus:pqcensus=$R/pqcensus/quantumguard-inventory.json" "cdxgen:cbom=$R/cdxgen.json"
echo "== Infrastructure-as-code, blind (45 cases, 61 positives)"
R=results/raw/blind_iac
python3 harness/score_iac.py sqan=$R/sqan_iac.jsonl qscan=$R/qscan.json pqcensus=$R/pqcensus/quantumguard-inventory.json \
  pqinv=$R/pqinv/inventory.json cbom=$R/cdxgen.json
