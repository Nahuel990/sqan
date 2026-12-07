import hashlib
import pathlib

import click
from cryptography.hazmat.primitives import serialization

from signer import keys


@click.group()
def main():
    pass


@main.command()
@click.option("--algo", type=click.Choice(["ed25519", "rsa-3072"]), default="ed25519", show_default=True)
@click.argument("out", type=click.Path())
def keygen(algo, out):
    key = keys.generate(algo)
    pathlib.Path(out).write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


@main.command()
@click.argument("keyfile")
@click.argument("artifact")
def sign(keyfile, artifact):
    key = serialization.load_pem_private_key(pathlib.Path(keyfile).read_bytes(), password=None)
    data = pathlib.Path(artifact).read_bytes()
    sig = keys.sign_blob(key, hashlib.sha256(data).digest())
    pathlib.Path(artifact + ".sig").write_bytes(sig)


if __name__ == "__main__":
    main()
