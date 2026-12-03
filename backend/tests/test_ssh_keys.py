"""The server SSH key and key-encoding helpers. No DB or network needed."""

import base64
import hashlib
import stat

import pytest

from src.auth import ssh_keys


def test_loading_a_missing_key_does_not_create_one(tmp_path):
    path = tmp_path / "id_ed25519"

    with pytest.raises(ssh_keys.ServerKeyError, match="install_backend.sh"):
        ssh_keys.load_server_key(path)
    assert not path.exists()


def test_key_is_created_private_and_reused(tmp_path):
    path = tmp_path / "keys" / "id_ed25519"

    first = ssh_keys.load_or_create_server_key(path)
    second = ssh_keys.load_or_create_server_key(path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert first.get_name() == "ssh-ed25519"
    assert first == second
    pub = (tmp_path / "keys" / "id_ed25519.pub").read_text()
    assert pub.strip() == ssh_keys.public_key_line(first)


def test_default_path_comes_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("ROOTMAP_SSH_KEY", str(tmp_path / "k"))
    assert ssh_keys.server_key_path() == tmp_path / "k"


def test_readable_key_is_refused(tmp_path):
    path = tmp_path / "id_ed25519"
    ssh_keys.load_or_create_server_key(path)
    path.chmod(0o644)

    with pytest.raises(ssh_keys.ServerKeyError, match="chmod 600"):
        ssh_keys.load_or_create_server_key(path)


def test_fingerprint_matches_openssh_format(tmp_path):
    key = ssh_keys.load_or_create_server_key(tmp_path / "k")
    expected = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")

    assert ssh_keys.fingerprint(key) == f"SHA256:{expected}"

