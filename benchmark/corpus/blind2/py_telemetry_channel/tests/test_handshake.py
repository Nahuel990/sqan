from cryptography.hazmat.primitives.asymmetric import ec, rsa

from channel import handshake


def test_both_sides_agree():
    a, b = handshake.new_ephemeral(), handshake.new_ephemeral()
    sa = handshake.derive_session(a, handshake.public_bytes(b), "b")
    sb = handshake.derive_session(b, handshake.public_bytes(a), "a")
    n = b"\x00" * 12
    assert sb.aead.decrypt(n, sa.aead.encrypt(n, b"x", None), None) == b"x"


def test_rejects_wrong_key_type():
    bogus = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    try:
        handshake.derive_session(bogus, b"\x04" + b"\x00" * 96, "x")
    except Exception:
        return
    raise AssertionError("expected failure")
