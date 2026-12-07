#!/bin/zsh
# Run every code scanner 3 times on corpus/code, record wall time. Versions pinned (see harness/VERSIONS.md).
cd "$(dirname "$0")/.." || exit 1
T=tools
for r in 1 2 3; do
  for tool in pqinv pqcensus qscan cdxgen; do
    o=results/raw/$tool/run$r; rm -rf $o; mkdir -p $o
    s=$(python3 -c 'import time;print(time.time())')
    case $tool in
      pqinv)    $T/bin/pq-inventory scan --repo corpus/code --format json --out $o --quiet --no-ssh >/dev/null 2>&1 ;;
      pqcensus) $T/.venv/bin/pqcensus audit corpus/code --format json --output $o --fail-on none --quiet >/dev/null 2>&1 ;;
      qscan)    $T/node_modules/.bin/qscan corpus/code --format json > $o/out.json 2>/dev/null ;;
      cdxgen)   docker run --rm -v "$PWD/corpus/code:/app:ro" -v "$PWD/$o:/out" ghcr.io/cdxgen/cdxgen:13.9.0 -r /app --include-crypto --no-install-deps -o /out/bom.json >/dev/null 2>&1 ;;
    esac
    e=$(python3 -c 'import time;print(time.time())')
    echo "{\"tool\":\"$tool\",\"run\":$r,\"seconds\":$(python3 -c "print(round($e-$s,3))")}" >> results/timing.jsonl
  done
done
