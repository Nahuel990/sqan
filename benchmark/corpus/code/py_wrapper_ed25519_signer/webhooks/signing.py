from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class WebhookSigner:
    """Signs outgoing webhook bodies; receivers verify with our public key."""

    def __init__(self, raw_key: bytes) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(raw_key)

    def header_for(self, body: bytes) -> str:
        return self._key.sign(body).hex()
