from pathlib import Path

import paramiko

from deploy import remote

FIXTURES = Path(__file__).parent / "fixtures"


def test_server_key_fixture_loads():
    key = paramiko.RSAKey.from_private_key_file(str(FIXTURES / "server_rsa.key"))
    assert key.get_bits() >= 2048


def test_key_path_override(monkeypatch, tmp_path):
    generated = paramiko.RSAKey.generate(2048)
    path = tmp_path / "id_test"
    generated.write_private_key_file(str(path))
    monkeypatch.setattr(remote, "KEY_PATH", str(path))
    assert remote.KEY_PATH == str(path)
