#!/bin/sh
set -eu
cfssl gencert -ca ca.pem -ca-key ca-key.pem -config ca-config.json pki/csr.json | cfssljson -bare payments
