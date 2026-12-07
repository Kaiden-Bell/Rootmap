"""SSH access to hosts from the server: installing tokens and running collections.

SSH access is a prerequisite!!!

  1. The admin installs RootMap's public key on the host by hand
     (install_backend.sh prints it and the commands).
  2. RootMap connects with its private key.
  3. It prepares the token directory.
  4. It installs the token.

Entry points:
- ``provision_host`` (CLI ``grant``): steps 2-4 for a host with no token yet.
- ``provision_or_rotate`` (dashboard "Provision token"): grant the first time,
  rotate afterwards.
- ``rotate_host_token`` (CLI ``rotate``): replace the token.
- ``collect_host`` (dashboard "Collect now"): run the collector on the host,
  which reports back to the API with its own token.

Safety rules:
  * Host keys are checked against the system known_hosts.
  * The token is sent over the SSH channel's stdin, never in a command string,
    and never appears in error messages.
  * The remote path must be absolute and made of safe characters before it's
    used in a command.

Reqs: paramiko, and the RootMap key in the SSH user's authorized_keys on the
host. The user is root, or has passwordless sudo.
"""

import hashlib
import os
import re
import shlex
import base64
import hmac
import socket
from pathlib import Path
from dataclasses import dataclass, field

import paramiko

from src.auth import ssh_keys
from src.auth.auth import issue_token, revoke_other_tokens

DEFAULT_TOKEN_PATH = "/etc/rootmap/token"
CONNECT_TIMEOUT_SECONDS = 10
COLLECT_TIMEOUT_SECONDS = 120
COLLECT_COMMAND = "rootmap-collect"
DEFAULT_API_PORT = 2005
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]+$")

class ProvisionError(Exception):
    """Provisioning failed. Messages never contain the token."""

class SSHAuthError(ProvisionError):
    """The host rejected the SSH login."""

class RemoteCommandError(ProvisionError):
    """A remote command exited non-zero."""

    def __init__(self, exit_status: int, message: str):
        super().__init__(message)
        self.exit_status = exit_status

@dataclass(frozen=True)
class SSHTarget:
    host: str
    port: int
    user: str
    pkey: paramiko.PKey = field(repr=False)

@dataclass(frozen=True)
class InstallSpec:
    token_path: str = DEFAULT_TOKEN_PATH

def _validate_path(path: str) -> str:
    """Validates a path for use in a shell command."""
    if not _SAFE_PATH.match(path) or ".." in path.split("/"):
        raise ProvisionError(f"Unsafe token path: {path!r}")

    return path

def _token_dir(spec: InstallSpec) -> str:
    return _validate_path(spec.token_path).rsplit("/", 1)[0] or "/"

def known_hosts_path() -> Path:
    """RootMap's own known_hosts: the hosts an admin trusted from the dashboard."""
    configured = os.environ.get("ROOTMAP_KNOWN_HOSTS")
    return Path(configured) if configured else ssh_keys.server_key_path().parent / "known_hosts"

def _known_hosts_name(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"

def _fingerprint(key: paramiko.PKey) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

def _load_known_hosts() -> paramiko.HostKeys:
    keys = paramiko.HostKeys()
    for path in (Path.home() / ".ssh" / "known_hosts", known_hosts_path()):
        if path.exists():
            keys.load(str(path))
    return keys

def fetch_host_key(host: str, port: int) -> paramiko.PKey:
    """The key the host offers, read without logging in. Nothing is trusted here."""
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT_SECONDS)
    except OSError as exc:
        raise ProvisionError(f"Could not reach {host}:{port}: {exc}") from None
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=CONNECT_TIMEOUT_SECONDS)
        return transport.get_remote_server_key()
    except paramiko.SSHException as exc:
        raise ProvisionError(f"SSH handshake with {host} failed: {exc}") from None
    finally:
        transport.close()

def _classify(key: paramiko.PKey, host: str, port: int) -> str:
    """trusted: same key saved. changed: a different key is saved. unknown: none saved."""
    known = _load_known_hosts().lookup(_known_hosts_name(host, port))
    saved = known.get(key.get_name()) if known else None
    if saved is None:
        return "unknown"
    return "trusted" if saved.asbytes() == key.asbytes() else "changed"

def host_key_status(host: str, port: int) -> dict[str, str]:
    key = fetch_host_key(host, port)
    return {
        "status": _classify(key, host, port),
        "fingerprint": _fingerprint(key),
        "key_type": key.get_name(),
    }

def trust_host_key(host: str, port: int, expected_fingerprint: str) -> dict[str, str]:
    """Save the host's key, but only if it is still the one the admin was shown."""
    key = fetch_host_key(host, port)
    fingerprint = _fingerprint(key)
    if not hmac.compare_digest(fingerprint, expected_fingerprint):
        raise ProvisionError(
            "The host key changed since it was displayed. Review the new fingerprint and try again."
        )
    status = _classify(key, host, port)
    if status == "changed":
        raise ProvisionError(
            f"A different key is already saved for {host}. If the host was reinstalled, "
            f"remove the old entry (ssh-keygen -R {host} -f {known_hosts_path()}) and try again."
        )
    if status == "unknown":
        path = known_hosts_path()
        keys = paramiko.HostKeys()
        if path.exists():
            keys.load(str(path))
        keys.add(_known_hosts_name(host, port), key.get_name(), key)
        path.parent.mkdir(parents=True, exist_ok=True)
        keys.save(str(path))
        path.chmod(0o600)
    return {"status": "trusted", "fingerprint": fingerprint, "key_type": key.get_name()}

def _connect(target: SSHTarget) -> paramiko.SSHClient:
    """Log in with the RootMap key only. Rejects unknown or changed host keys."""
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    if known_hosts_path().exists():
        client.load_host_keys(str(known_hosts_path()))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    try:
        client.connect(
            target.host,
            port=target.port,
            username=target.user,
            pkey=target.pkey,
            look_for_keys=False,
            allow_agent=False,
            timeout=CONNECT_TIMEOUT_SECONDS,
            banner_timeout=CONNECT_TIMEOUT_SECONDS,
        )
    except paramiko.AuthenticationException:
        client.close()
        raise SSHAuthError(
            f"SSH login as {target.user}@{target.host} was rejected. Add the RootMap "
            f"public key to {target.user}'s ~/.ssh/authorized_keys on the host."
        ) from None
    except paramiko.BadHostKeyException:
        client.close()
        raise ProvisionError(
            f"The host key of {target.host} changed since it was trusted. "
            "Check that the host was not replaced, then remove the old entry and trust it again."
        ) from None
    except paramiko.SSHException as exc:
        client.close()
        if "not found in known_hosts" in str(exc):
            raise ProvisionError(
                f"The host key of {target.host} is not trusted yet. "
                "Open Install for this host and click Trust this host."
            ) from None
        raise ProvisionError(f"SSH connection to {target.host} failed: {exc}") from None

    return client

def _run(client: paramiko.SSHClient, command: str, stdin_data: bytes | None = None, timeout: float | None = None) -> bytes:
    """Run a remote command, and return its stdout. ``timeout`` (seconds) bounds
    the whole command, not just each read."""
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    if stdin_data is not None:
        stdin.write(stdin_data)
        stdin.channel.shutdown_write()
    if not stdout.channel.status_event.wait(timeout):
        stdout.channel.close()
        raise ProvisionError(f"Remote command timed out after {timeout:g}s.")
    status = stdout.channel.recv_exit_status()
    if status != 0:
        err = stderr.read().decode(errors="replace").strip()
        raise RemoteCommandError(status, f"Remote command failed (exit {status}): {err}")

    return stdout.read()

def _load_server_key(server_key: paramiko.PKey | None) -> paramiko.PKey:
    if server_key is not None: return server_key
    try:
        return ssh_keys.load_server_key()
    except ssh_keys.ServerKeyError as exc:
        raise ProvisionError(str(exc)) from None

def _token_dir_command(user: str, spec: InstallSpec) -> str:
    """Create the token directory owned by ``user``, so later rotations as that
    user can replace the token without sudo. Root runs it directly; any other
    user needs passwordless sudo (-n never prompts)."""
    command = f"install -d -m 700 -o {shlex.quote(user)} {shlex.quote(_token_dir(spec))}"
    return command if user == "root" else f"sudo -n {command}"

def _install_command(spec: InstallSpec) -> str:
    """Build the remote shell command that writes the token file with priv permissions."""
    path = _validate_path(spec.token_path)
    tmp = f"{path}.tmp"
    return (
        "umask 077 && "
        f"cat > {shlex.quote(tmp)} && "
        f"chmod 600 {shlex.quote(tmp)} && "
        f"mv {shlex.quote(tmp)} {shlex.quote(path)}"
    )

def _install_token(client: paramiko.SSHClient, token: str, spec: InstallSpec) -> None:
    """Write the token over an open connection, then confirm the file's hash matches it."""
    _run(client, _install_command(spec), stdin_data=token.encode("utf-8"))
    path = shlex.quote(_validate_path(spec.token_path))
    remote_hash = _run(client, f"sha256sum {path} | cut -d' ' -f1").decode().strip()
    if remote_hash != hashlib.sha256(token.encode("utf-8")).hexdigest():
        raise ProvisionError("Token on host does not match the one issued.")

def _host_for_provisioning(connection, host_id: int, *, allow_inactive: bool = False) -> dict:
    """Look up an enrolled host's address, SSH port and SSH user, or raise ProvisionError.

    Only a grant passes ``allow_inactive``: granting a token is how a deactivated
    host comes back.
    """
    row = connection.execute(
        "SELECT host_ip, ssh_port, ssh_username FROM hosts "
        "WHERE host_id = %s AND NOT discovered AND (is_active OR %s)",
        (host_id, allow_inactive),
    ).fetchone()
    if row is None:
        raise ProvisionError(f"Host {host_id} does not exist or is inactive.")
    return row

def _has_active_token(connection, host_id: int) -> bool:
    """True if the host has a token that is neither revoked nor expired."""
    return connection.execute(
        "SELECT EXISTS (SELECT 1 FROM host_tokens WHERE host_id = %s AND NOT is_revoked "
        "AND (expires_at IS NULL OR expires_at > now())) AS active",
        (host_id,),
    ).fetchone()["active"]

def _server_key_target(connection, host_id: int, server_key: paramiko.PKey | None, not_set_up_message: str) -> tuple[dict, SSHTarget]:
    """The host row, and a login as its recorded SSH user with the server key."""
    host = _host_for_provisioning(connection, host_id)
    if not _has_active_token(connection, host_id):
        raise ProvisionError(not_set_up_message)
    target = SSHTarget(host["host_ip"], host["ssh_port"], host["ssh_username"],
                       pkey=_load_server_key(server_key))
    return host, target

def provision_host(connection, host_id: int, *, ssh_user: str = "root", spec: InstallSpec = InstallSpec(), server_key: paramiko.PKey | None = None) -> None:
    """Install a token on a host that has none: first-time setup, or bringing back a
    deactivated host (which reactivates it).

    The RootMap key must already be in ``ssh_user`` authorized_keys on the host.
    """
    # 1. The host must exist and not have a token already.
    host = _host_for_provisioning(connection, host_id, allow_inactive=True)
    if _has_active_token(connection, host_id):
        raise ProvisionError(f"Host {host_id} already has an active token. Use rotate instead.")
    target = SSHTarget(host["host_ip"], host["ssh_port"], ssh_user, pkey=_load_server_key(server_key))
    try:
        # 2. Connect with the RootMap key.
        token = issue_token(connection, host_id)
        client = _connect(target)
        try:
            # 3. Prepare the token directory.
            try:
                _run(client, _token_dir_command(ssh_user, spec))
            except ProvisionError:
                if ssh_user == "root": raise
                raise ProvisionError(
                    f"{ssh_user} on {host['host_ip']} needs passwordless sudo to create "
                    f"{_token_dir(spec)}."
                ) from None
            # 4. Install the token.
            _install_token(client, token, spec)
        finally:
            client.close()

        # 5. Remember which account the key logs in as, for rotate and collect,
        #    and mark the host active (a deactivated host comes back here).
        connection.execute(
            "UPDATE hosts SET ssh_username = %s, is_active = TRUE WHERE host_id = %s",
            (ssh_user, host_id),
        )
    except Exception:
        connection.rollback()
        raise
    connection.commit()

def rotate_host_token(connection, host_id: int, *, spec: InstallSpec = InstallSpec(), server_key: paramiko.PKey | None = None) -> None:
    """Issue a new token and install it using the server key. The old tokens are
    revoked only after the new one is confirmed on the host."""
    _, target = _server_key_target(connection, host_id, server_key, f"Host {host_id} has not been set up yet. Run grant first.")
    try:
        new_token = issue_token(connection, host_id)
        client = _connect(target)
        try:
            _install_token(client, new_token, spec)
        finally:
            client.close()
        revoke_other_tokens(connection, host_id, keep_token=new_token)
    except Exception:
        connection.rollback()
        raise
    connection.commit()

def provision_or_rotate(connection, host_id: int, *, spec: InstallSpec = InstallSpec(), server_key: paramiko.PKey | None = None) -> None:
    """The dashboard's "Provision token" button.

    A host that was never set up gets a grant as root; one that was already set
    up gets a rotate.
    """
    if _has_active_token(connection, host_id):
        rotate_host_token(connection, host_id, spec=spec, server_key=server_key)
    else:
        provision_host(connection, host_id, spec=spec, server_key=server_key)

def _head_url(client: paramiko.SSHClient) -> str:
    """The API URL the host should report to: ROOTMAP_PUBLIC_URL if set, otherwise
    this server's address on the SSH connection plus the API port."""
    configured = os.environ.get("ROOTMAP_PUBLIC_URL")
    if configured: return configured.rstrip("/")
    local_ip = client.get_transport().sock.getsockname()[0]
    if ":" in local_ip:
        local_ip = f"[{local_ip}]"
    port = os.environ.get("ROOTMAP_API_PORT", str(DEFAULT_API_PORT))
    return f"http://{local_ip}:{port}"

def collect_host(connection, host_id: int, *, server_key: paramiko.PKey | None = None) -> dict:
    """The dashboard's "Collect now" button: run the collector on the host over SSH.

    The collector sends its report to the API with the host's own token, so the
    report is stored exactly like a scheduled one.
    """
    host, target = _server_key_target(connection, host_id, server_key, f"Host {host_id} has no token yet. Provision a token first.")
    client = _connect(target)
    try:
        command = (
            f"ROOTMAP_HEAD_URL={shlex.quote(_head_url(client))} "
            f"ROOTMAP_ALLOW_INSECURE=1 {COLLECT_COMMAND}"
        )
        try:
            output = _run(client, command, timeout=COLLECT_TIMEOUT_SECONDS)
        except RemoteCommandError as exc:
            if exc.exit_status == 127:
                raise ProvisionError(
                    f"{COLLECT_COMMAND} was not found on {host['host_ip']}. "
                    "Run client/install_client.sh on the host."
                ) from None
            raise
    finally:
        client.close()

    message = output.decode(errors="replace").strip()
    match = re.search(r"scan (\d+)", message)
    return {"scan_id": int(match.group(1)) if match else None, "message": message}