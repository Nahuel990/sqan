#!/bin/sh
# Generates test-only certs and SSH host keys into ./keys (not for any real use).
set -eu
cd "$(dirname "$0")"
mkdir -p keys
O=${OPENSSL:-openssl}
$O req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout keys/rsa.key -out keys/rsa.crt 2>/dev/null
$O req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout keys/ecdsa.key -out keys/ecdsa.crt 2>/dev/null
rm -f keys/ssh_host_ed25519_key keys/ssh_host_ed25519_key.pub
ssh-keygen -q -t ed25519 -N '' -f keys/ssh_host_ed25519_key
chmod 644 keys/*.key keys/*.crt
echo "keys written to $(pwd)/keys"
