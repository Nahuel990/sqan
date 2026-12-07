#!/bin/zsh
# Run TLS/SSH scanners against the 12 local endpoints (127.0.0.1 only). Usage: harness/run_endpoints.sh <run>
cd "$(dirname "$0")/.." || exit 1
r=$1; T=tools
TLS=(8443 8444 8445 8446 8447 8448 8449 8450 8451); SSH=(2222 2223 2224)
t() { python3 -c 'import time;print(time.time())'; }
log() { echo "{\"tool\":\"$1\",\"run\":$r,\"seconds\":$(python3 -c "print(round($3-$2,3))")}" >> results/timing_endpoints.jsonl; }
# sslyze (TLS only)
o=results/raw/ep_sslyze/run$r; rm -rf $o; mkdir -p $o; s=$(t)
$T/.venv/bin/sslyze --supported_groups --certinfo --json_out=$o/out.json ${TLS/#/127.0.0.1:} >/dev/null 2>&1; log sslyze $s $(t)
# testssl.sh (TLS; it also prints SSH? no) one host at a time
o=results/raw/ep_testssl/run$r; rm -rf $o; mkdir -p $o; s=$(t)
for p in $TLS; do docker run --rm -v "$PWD/$o:/out" ghcr.io/testssl/testssl.sh:3.2 --quiet --fs -S --jsonfile-pretty /out/$p.json host.docker.internal:$p >/dev/null 2>&1; done; log testssl $s $(t)
# pq-inventory (TLS + SSH)
o=results/raw/ep_pqinv/run$r; rm -rf $o; mkdir -p $o; s=$(t)
D=$(printf "127.0.0.1:%s," $TLS)$(printf "ssh://127.0.0.1:%s," $SSH)
$T/bin/pq-inventory scan --domains ${D%,} --no-jwks --format json --out $o --quiet >/dev/null 2>&1; log pqinv $s $(t)
# qProbe (TLS + SSH)
o=results/raw/ep_qprobe/run$r; rm -rf $o; mkdir -p $o; s=$(t)
for p in $TLS; do $T/node_modules/.bin/qprobe --i-own-this --tls --format json 127.0.0.1:$p > $o/$p.json 2>/dev/null; done
for p in $SSH; do $T/node_modules/.bin/qprobe --i-own-this --ssh --format json 127.0.0.1:$p > $o/$p.json 2>/dev/null; done; log qprobe $s $(t)
