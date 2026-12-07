import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

JWT_ISSUER = os.environ.get("JWT_ISSUER", "https://auth.ledgerline.internal")
JWT_ALGORITHM = "RS256"
JWT_PRIVATE_KEY_PATH = BASE_DIR / "keys" / "jwt_signing.pem"
JWT_TTL_SECONDS = int(os.environ.get("JWT_TTL_SECONDS", "900"))
