import os

import paramiko

KEY_PATH = os.path.expanduser(os.environ.get("DEPLOY_KEY", "~/.ssh/deploy_ed25519"))


def connect(host: str, user: str = "deploy") -> paramiko.SSHClient:
    key = paramiko.Ed25519Key.from_private_key_file(KEY_PATH)
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username=user, pkey=key, look_for_keys=False, allow_agent=False)
    return client


def run(host: str, command: str):
    client = connect(host)
    try:
        _, stdout, stderr = client.exec_command(command, timeout=60)
        code = stdout.channel.recv_exit_status()
        return code, stdout.read().decode(), stderr.read().decode()
    finally:
        client.close()
