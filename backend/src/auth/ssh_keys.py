"""The RootMap server's own SSH key.

There is ONE server key for all hosts, created by install_backend.sh. Its private
half stays on the server (path from ``ROOTMAP_SSH_KEY``); the admin adds its public
half to each host's authorized_keys by hand. The key is never stored in the database.
"""

import base64
import hashlib
import os
from pathlib import Path

import paramiko

DEFAULT_KEY_PATH = "~/.config/rootmap/id_ed25519"
KEY_COMMENT = "rootmap-head"

class ServerKeyError(Exception):
    """The server key is missing, unreadable, or has unsafe permissions."""

def server_key_path() -> Path:
    """Where the server's private key lives (``ROOTMAP_SSH_KEY`` or the default)."""
    return Path(os.environ.get("ROOTMAP_SSH_KEY", DEFAULT_KEY_PATH)).expanduser()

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