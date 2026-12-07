"""Session key setup between a field gateway and the collector."""
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP384R1()
INFO = b"telemetry-channel v1"


@dataclass
class Session:
    aead: AESGCM
    peer_id: str


def new_ephemeral():
    return ec.generate_private_key(CURVE)


def public_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def derive_session(own_key, peer_public: bytes, peer_id: str) -> Session:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, peer_public)
    shared = own_key.exchange(ec.ECDH(), peer)
    okm = HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=INFO).derive(shared)
    return Session(aead=AESGCM(okm), peer_id=peer_id)
