# PQ-Bench local endpoints

Test-only TLS and SSH servers for scoring scanners. All ports bind to 127.0.0.1 only. Labels: `../../labels/endpoints.jsonl`.

## Start / stop
```sh
cd corpus/endpoints
OPENSSL=/path/to/openssl-3.x ./gen-keys.sh   # once; writes ./keys (test-only certs + SSH host key)
docker compose up -d --build
docker compose down                           # stop
```
`gen-keys.sh` needs OpenSSL 3.x (`-addext`); macOS `/usr/bin/openssl` is LibreSSL. Set `OPENSSL` or put OpenSSL 3 first in PATH.

## Endpoints
| port | name | server | groups / kex accepted | cert / host key |
|---|---|---|---|---|
| 8443 | tls-nginx-classic-rsa | nginx | X25519, P-256 (TLS 1.2+1.3) | RSA-2048 |
| 8444 | tls-nginx-classic-ecdsa | nginx | X25519, P-256 (TLS 1.2+1.3) | ECDSA P-256 |
| 8445 | tls-nginx-hybrid | nginx | X25519MLKEM768, X25519 | ECDSA P-256 |
| 8446 | tls-nginx-hybrid-only | nginx | X25519MLKEM768 | ECDSA P-256 |
| 8447 | tls-nginx-mlkem-only | nginx | MLKEM768 (pure) | ECDSA P-256 |
| 8448 | tls-nginx-tls12-rsa-kx | nginx | TLS 1.2, RSA key transport | RSA-2048 |
| 8449 | tls-nginx-misconfig-prefer-classic | nginx | X25519 first, X25519MLKEM768 second | ECDSA P-256 |
| 8450 | tls-openssl-sserver-hybrid | openssl s_server | X25519MLKEM768, X25519 | RSA-2048 |
| 8451 | tls-caddy-default | Caddy (Go crypto/tls defaults) | X25519MLKEM768, X25519, P-256 | ECDSA P-256 |
| 2222 | ssh-openssh-default | OpenSSH 10.0 | default (mlkem768x25519 first) | ssh-ed25519 |
| 2223 | ssh-openssh-curve25519-only | OpenSSH 10.0 | curve25519-sha256 | ssh-ed25519 |
| 2224 | ssh-openssh-sntrup-classic | OpenSSH 10.0 | sntrup761x25519, curve25519, ecdh-nistp256 | ssh-ed25519 |

## Versions (checked inside containers, 2026-12-05)
- nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de: nginx 1.29.8, built with OpenSSL 3.5.5, running OpenSSL 3.5.6.
- alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f + openssl 3.5.10-r0, openssh-server 10.0_p1-r11 (`sshd -V`: OpenSSH_10.0p2). Package pins may disappear from the Alpine mirror; then the build fails rather than silently changing version.
- caddy:2.10-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d: Caddy v2.10.2, go1.25.0.
Digests are the multi-arch index digests pulled on an Apple Silicon Mac (arm64).

## Label fields
- `kex_offered`: groups/kex the server accepted when the client offered only that one (TLS, OpenSSL 3.5.0 `s_client -groups X`), or the server KEXINIT list (SSH, `ssh -vv`). Groups tried: X25519MLKEM768, MLKEM768, MLKEM1024, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X448, P-256, P-384, P-521, ffdhe2048.
- `default_negotiated`: what a default OpenSSL 3.5.0 client / OpenSSH 10.5 client got.
- `qv_kex`: true if the server accepts at least one quantum-vulnerable key exchange (incl. classic fallback next to a hybrid).
- `qv_sig`: certificate or host key is RSA, ECDSA or EdDSA (all here are).

## Verify
```sh
openssl s_client -connect 127.0.0.1:8445 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E "Negotiated TLS1.3 group|Peer Temp Key"
ssh -vv -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes x@127.0.0.1 true 2>&1 | grep "kex: algorithm"
```

## Change log
- 2026-12-06: Caddy (8451) site address changed from `https://localhost:8451, https://127.0.0.1:8451` to `https://:8451` because clients that connect by IP without SNI (or with another SNI) got "internal error". Re-verified with s_client without SNI: same groups accepted as labeled. Found when the first endpoint tool run failed on 8451; all endpoint tools are rerun after this change.
