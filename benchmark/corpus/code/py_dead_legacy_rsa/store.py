import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = bytes.fromhex(os.environ["STORE_KEY_HEX"])


def encrypt_record(record: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(KEY).encrypt(nonce, record, None)


# Old scheme, kept for reference until all records are migrated:
# wrapped = rsa_pub.encrypt(record, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
