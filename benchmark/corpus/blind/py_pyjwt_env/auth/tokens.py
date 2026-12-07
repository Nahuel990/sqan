import os
import time

import jwt

TOKEN_ALG = os.environ.get("TOKEN_ALG", "ES256")
ISSUER = os.environ.get("TOKEN_ISSUER", "https://id.internal")

with open(os.environ["TOKEN_KEY_FILE"], "rb") as fh:
    _PRIVATE_KEY = fh.read()


def issue(sub: str, scopes: list[str], ttl: int = 900) -> str:
    now = int(time.time())
    claims = {"sub": sub, "iss": ISSUER, "aud": "api", "iat": now, "exp": now + ttl, "scope": " ".join(scopes)}
    return jwt.encode(claims, _PRIVATE_KEY, algorithm=TOKEN_ALG)


def verify(token: str, public_key: bytes) -> dict:
    return jwt.decode(token, public_key, algorithms=[TOKEN_ALG], audience="api", issuer=ISSUER)
