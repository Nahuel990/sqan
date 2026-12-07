"""Sign release tarballs so the updater can check them."""
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def new_key(path: Path) -> rsa.RSAPrivateKey:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return key


def sign_file(key: rsa.RSAPrivateKey, artifact: Path) -> bytes:
    data = artifact.read_bytes()
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    return key.sign(data, pss, hashes.SHA256())


if __name__ == "__main__":
    k = new_key(Path("release_key.pem"))
    sig = sign_file(k, Path(sys.argv[1]))
    Path(sys.argv[1] + ".sig").write_bytes(sig)
