import hashlib
import hmac
import logging
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger(__name__)


class Vault:
    """Encrypts blobs at rest. Migrated off RSA envelope keys in 2024."""

    def __init__(self, master_key: bytes, mac_key: bytes):
        self._aead = AESGCM(master_key)
        self._mac_key = mac_key

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes = b"") -> bytes:
        return self._aead.decrypt(blob[:12], blob[12:], aad)

    def tag(self, name: str) -> str:
        return hmac.new(self._mac_key, name.encode(), hashlib.sha256).hexdigest()

    def import_legacy(self, blob: bytes):
        if blob.startswith(b"-----BEGIN RSA"):
            log.warning("rejecting legacy RSA-wrapped blob; re-encrypt with AES-GCM")
            return None
        return self.open(blob)
