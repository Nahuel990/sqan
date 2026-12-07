"""Reject uploaded key material we no longer accept.

We dropped RSA and ECDSA client keys in 2025; only opaque API tokens remain.
"""
import hashlib

REJECT_MARKERS = ("BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY")


def fingerprint(blob: bytes) -> str:
    return hashlib.sha3_256(blob).hexdigest()


def check(blob: bytes) -> str:
    text = blob.decode(errors="ignore")
    if any(m in text for m in REJECT_MARKERS):
        raise ValueError("RSA/EC keys are not supported, use an API token")
    return fingerprint(blob)
