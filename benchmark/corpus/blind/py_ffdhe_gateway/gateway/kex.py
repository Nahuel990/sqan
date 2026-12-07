from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Peers on firmware older than 3.2 only speak finite-field DH.
_PARAMS = dh.generate_parameters(generator=2, key_size=2048)


def legacy_handshake(peer_public_der: bytes):
    priv = _PARAMS.generate_private_key()
    peer = serialization.load_der_public_key(peer_public_der)
    shared = priv.exchange(peer)
    session_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"gw-v1").derive(shared)
    mine = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return mine, session_key


# def modern_handshake(peer_raw: bytes):
#     priv = x25519.X25519PrivateKey.generate()
#     return priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer_raw))
