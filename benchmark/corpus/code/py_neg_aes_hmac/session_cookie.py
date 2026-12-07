import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENC_KEY = hashlib.sha256(os.environ["COOKIE_SECRET"].encode() + b"enc").digest()
MAC_KEY = hashlib.sha256(os.environ["COOKIE_SECRET"].encode() + b"mac").digest()


def pack(payload: bytes) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(ENC_KEY).encrypt(nonce, payload, b"cookie")
    tag = hmac.new(MAC_KEY, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + ct + tag).decode()
