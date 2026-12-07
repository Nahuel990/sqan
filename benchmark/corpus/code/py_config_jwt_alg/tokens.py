import time
import tomllib
from pathlib import Path

import jwt

with open("settings.toml", "rb") as fh:
    AUTH = tomllib.load(fh)["auth"]

PRIVATE_KEY = Path(AUTH["private_key_path"]).read_text()


def issue(user_id: str) -> str:
    now = int(time.time())
    claims = {"sub": user_id, "iss": AUTH["issuer"], "iat": now, "exp": now + AUTH["token_ttl_seconds"]}
    return jwt.encode(claims, PRIVATE_KEY, algorithm=AUTH["jwt_algorithm"])
