from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Create a new token signing key pair in the secrets directory"

    def add_arguments(self, parser):
        parser.add_argument("--out", default="/run/secrets")

    def handle(self, *args, **opts):
        out = Path(opts["out"])
        key = ec.generate_private_key(ec.SECP256R1())
        (out / "jwt_es256.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (out / "jwt_es256.pub").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.stdout.write(self.style.SUCCESS("new signing key written"))
