import os
import socket

from channel import handshake


def open_channel(host, port, gateway_id):
    eph = handshake.new_ephemeral()
    with socket.create_connection((host, port)) as s:
        s.sendall(handshake.public_bytes(eph))
        peer_pub = s.recv(97)
        session = handshake.derive_session(eph, peer_pub, gateway_id)
        nonce = os.urandom(12)
        s.sendall(nonce + session.aead.encrypt(nonce, b"hello", None))
    return session
