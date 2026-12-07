import io

import paramiko


def make_deploy_key(comment: str) -> tuple[str, str]:
    """Return (private PEM, authorized_keys line) for a new deploy key."""
    key = paramiko.RSAKey.generate(bits=3072)
    buf = io.StringIO()
    key.write_private_key(buf)
    return buf.getvalue(), f"{key.get_name()} {key.get_base64()} {comment}"
