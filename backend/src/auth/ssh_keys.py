"""The RootMap server's own SSH key.

There is ONE server key for all hosts. Its private half stays on the server
(path from ``ROOTMAP_SSH_KEY``); its public half is installed on each host by
``cli grant``. The key is never stored in the database.
"""

import base64
import hashlib
import os
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEFAULT_KEY_PATH = "~/.config/rootmap/id_ed25519"
KEY_COMMENT = "rootmap-head"

class ServerKeyError(Exception):
    """The server key is missing, unreadable, or has unsafe permissions."""

def server_key_path() -> Path:
    """Where the server's private key lives (``ROOTMAP_SSH_KEY`` or the default)."""
    return Path(os.environ.get("ROOTMAP_SSH_KEY", DEFAULT_KEY_PATH)).expanduser()

def _write_private(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` with ``mode`` from the start; never overwrite an existing file."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)

def _generate(path: Path) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    _write_private(path, private, 0o600)
    pub_path = path.with_name(path.name + ".pub")
    pub_path.unlink(missing_ok=True)
    _write_private(pub_path, public + f" {KEY_COMMENT}\n".encode(), 0o644)

def load_or_create_server_key(path: Path | None = None) -> paramiko.PKey:
    """Load the server key, generating an Ed25519 key on first use."""
    path = path or server_key_path()
    if not path.exists():
        _generate(path)
    return load_server_key(path)

def load_server_key(path: Path | None = None) -> paramiko.PKey:
    """Load the server key, which install_backend.sh creates. Never generates one:
    a new key wouldn't be installed on any host.

    Refuses a key file that other users can read, like OpenSSH does.
    """
    path = path or server_key_path()
    if not path.exists():
        raise ServerKeyError(
            f"No RootMap SSH key at {path}. Run backend/install_backend.sh to create it."
        )
    if path.stat().st_mode & 0o077:
        raise ServerKeyError(f"{path} is accessible by other users; chmod 600 it.")
    try:
        return paramiko.Ed25519Key.from_private_key_file(str(path))
    except (OSError, paramiko.SSHException) as exc:
        raise ServerKeyError(f"Cannot load server SSH key {path}: {exc}") from None


def public_key_line(key: paramiko.PKey) -> str:
    """The key as one authorized_keys/known_hosts line: ``<type> <base64> rootmap-head``."""
    return f"{key.get_name()} {key.get_base64()} {KEY_COMMENT}"


def fingerprint(key: paramiko.PKey) -> str:
    """OpenSSH-style fingerprint, e.g. ``SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU``."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

