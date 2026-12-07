"""Envelope encryption for archived records.

Version 2 of the format. Version 1 wrapped the data key with RSA-OAEP; that
code was removed in 2025 and v1 archives are re-wrapped by the migration job.
"""
import logging
import os

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger("envelope")
KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"


def seal(recipient_pub: bytes, plaintext: bytes) -> dict:
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        ct, shared = kem.encap_secret(recipient_pub)
    nonce = os.urandom(12)
    return {"v": 2, "kem_ct": ct, "nonce": nonce,
            "body": AESGCM(shared).encrypt(nonce, plaintext, b"v2")}


def sign_manifest(secret_key: bytes, manifest: bytes) -> bytes:
    with oqs.Signature(SIG_ALG, secret_key) as signer:
        return signer.sign(manifest)


def open_v1(blob):
    log.error("v1 (RSA-OAEP) envelope received; run the re-wrap migration first")
    raise ValueError("unsupported envelope version 1")
