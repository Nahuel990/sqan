from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SIGNING_CURVE = ec.SECP384R1()
SIGNING_HASH = hashes.SHA384()


def new_signing_key():
    return ec.generate_private_key(SIGNING_CURVE)


def sign_blob(private_key, data: bytes) -> bytes:
    return private_key.sign(data, ec.ECDSA(SIGNING_HASH))


def export_public(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
