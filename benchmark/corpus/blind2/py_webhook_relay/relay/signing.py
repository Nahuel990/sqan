import hashlib
import hmac
import time

# Partners verify these signatures with a shared secret. An earlier version
# offered asymmetric signatures; kept here until the partner API v3 is retired.
#
# from cryptography.hazmat.primitives.asymmetric import ec
# from cryptography.hazmat.primitives import hashes
# _SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())
#
# def sign_v2(body: bytes) -> bytes:
#     return _SIGNING_KEY.sign(body, ec.ECDSA(hashes.SHA256()))


def sign(secret: bytes, body: bytes) -> str:
    ts = str(int(time.time()))
    mac = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"
