import json

from app.crypto_utils import export_public, new_signing_key, sign_blob


class ReceiptSigner:
    def __init__(self):
        self._key = new_signing_key()
        self.public_pem = export_public(self._key)

    def sign(self, receipt: dict) -> dict:
        body = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        return {"receipt": receipt, "sig": sign_blob(self._key, body).hex()}
