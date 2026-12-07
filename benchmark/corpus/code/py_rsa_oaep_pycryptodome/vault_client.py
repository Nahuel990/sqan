"""Wrap a per-file data key with the vault's RSA public key before upload."""
import os

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA


def seal(vault_pub_pem: bytes, plaintext: bytes) -> dict:
    data_key = os.urandom(32)
    aes = AES.new(data_key, AES.MODE_GCM)
    body, tag = aes.encrypt_and_digest(plaintext)
    vault_key = RSA.import_key(vault_pub_pem)
    wrapped = PKCS1_OAEP.new(vault_key, hashAlgo=SHA256).encrypt(data_key)
    return {"wrapped_key": wrapped, "nonce": aes.nonce, "tag": tag, "body": body}
