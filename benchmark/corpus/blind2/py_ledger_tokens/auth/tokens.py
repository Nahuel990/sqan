import time
import uuid

import jwt
from cryptography.hazmat.primitives import serialization

import settings


class TokenIssuer:
    """Issues and checks access tokens for the ledger API."""

    def __init__(self, key_path=settings.JWT_PRIVATE_KEY_PATH):
        with open(key_path, "rb") as fh:
            self._private_key = serialization.load_pem_private_key(fh.read(), password=None)
        self._public_key = self._private_key.public_key()

    def issue(self, subject, scopes):
        now = int(time.time())
        claims = {
            "iss": settings.JWT_ISSUER,
            "sub": subject,
            "scope": " ".join(scopes),
            "iat": now,
            "exp": now + settings.JWT_TTL_SECONDS,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(claims, self._private_key, algorithm=settings.JWT_ALGORITHM)

    def verify(self, token):
        return jwt.decode(token, self._public_key, algorithms=[settings.JWT_ALGORITHM],
                          issuer=settings.JWT_ISSUER)
