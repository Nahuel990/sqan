#!/usr/bin/env bash
set -euo pipefail

mkdir -p keys certs

ssh-keygen -t ed25519 -N "" -C "ops@bootstrap" -f keys/ops_ed25519
# ssh-keygen -t dsa -N "" -f keys/legacy_dsa

openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=bootstrap.internal" -keyout certs/web.key -out certs/web.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out certs/mtls.key

openssl genpkey -algorithm ML-DSA-65 -out certs/signing-mldsa.key
