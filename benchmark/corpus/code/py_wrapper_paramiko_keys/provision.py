import sys
from pathlib import Path

from infra.sshkeys import make_deploy_key


def main(host: str) -> None:
    priv, pub = make_deploy_key(f"deploy@{host}")
    Path(f"{host}.key").write_text(priv)
    print(pub)


if __name__ == "__main__":
    main(sys.argv[1])
