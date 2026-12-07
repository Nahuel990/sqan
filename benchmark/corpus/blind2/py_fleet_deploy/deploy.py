import os
import sys

import paramiko
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))


def connect(host, user, key_file):
    pkey = paramiko.RSAKey.from_private_key_file(os.path.expanduser(key_file))
    client = paramiko.SSHClient()
    client.load_host_keys(os.path.join(HERE, "known_hosts"))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username=user, pkey=pkey,
                   disabled_algorithms={"pubkeys": ["ssh-dss"], "keys": ["ssh-dss"]})
    return client


def main(release):
    inv = yaml.safe_load(open(os.path.join(HERE, "inventory.yaml")))
    for host in inv["hosts"]:
        c = connect(host, inv["user"], inv["key_file"])
        _, out, _ = c.exec_command(f"sudo /opt/fleet/bin/activate {release}")
        print(host, out.read().decode().strip())
        c.close()


if __name__ == "__main__":
    main(sys.argv[1])
