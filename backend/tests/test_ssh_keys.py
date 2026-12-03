"""The server SSH key and key-encoding helpers. No DB or network needed."""

import base64
import hashlib

import pytest

from src.auth import ssh_keys


def test_loading_a_missing_key_does_not_create_one(tmp_path):
    path = tmp_path / "id_ed25519"

    with pytest.raises(ssh_keys.ServerKeyError, match="install_backend.sh"):
        ssh_keys.load_server_key(path)
    assert not path.exists()


def test_loads_the_installed_key(server_key_file):
    key = ssh_keys.load_server_key(server_key_file)

    assert key.get_name() == "ssh-ed25519"


def test_default_path_comes_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("ROOTMAP_SSH_KEY", str(tmp_path / "k"))
    assert ssh_keys.server_key_path() == tmp_path / "k"


def test_readable_key_is_refused(server_key_file):
    server_key_file.chmod(0o644)

    with pytest.raises(ssh_keys.ServerKeyError, match="chmod 600"):
        ssh_keys.load_server_key(server_key_file)


def test_fingerprint_matches_openssh_format(server_key_file):
    key = ssh_keys.load_server_key(server_key_file)
    expected = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")

    assert ssh_keys.fingerprint(key) == f"SHA256:{expected}"

