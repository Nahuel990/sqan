# deploy

Trust material for the internal services.

- `tls/ca.crt`: internal root. Rotation to a post-quantum root is tracked in OPS-412; until then
  clients keep trusting the RSA root.
- `keys/release_mldsa65.pub.pem`: verifies release signatures (ML-DSA-65).
- `tests/fixtures/expired_dsa.pem` is only used by the parser tests.
