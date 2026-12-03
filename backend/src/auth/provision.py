"""SSH access to hosts from the server: installing tokens and running collections.

Entry points:
- ``provision_host`` (CLI ``grant``): first-time setup with an existing sudo
  account on the host, logging in with its password (used once, never stored)
  or a key. Adds the server's public key to that account and installs a token.
- ``provision_or_rotate`` (dashboard "Provision token"): logs in as root with
  the server key, which the admin installed on the host by hand. Grants the
  first time, rotates afterwards.
- ``rotate_host_token`` (CLI ``rotate``): replaces the token, logging in as
  ``hosts.ssh_username`` with the server key.
- ``collect_host`` (dashboard "Collect now"): runs the collector on the host,
  which reports back to the API with its own token.

Safety rules:
  * Host keys are checked against the system known_hosts.
  * Secrets (password, token) are sent over the SSH channel's stdin, never in a
    command string, and never appear in error messages.
  * The remote path must be absolute and made of safe characters before it's
    used in a command.

Reqs: paramiko, plus SSH access to the host as root or a sudo-capable account.
"""

import hashlib
import os
import re
import shlex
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
    """Provisioning failed. Messages never contain the token or password."""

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
    password: str | None = field(default=None, repr=False)
    pkey: paramiko.PKey | None = field(default=None, repr=False)
    key_filename: str | None = None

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

def _connect(target: SSHTarget) -> paramiko.SSHClient:
    """Open an SSH connection that rejects unknown or changed host keys."""
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    if target.pkey is not None:
        auth = {"pkey": target.pkey, "look_for_keys": False, "allow_agent": False}
    elif target.key_filename is not None:
        auth = {"key_filename": target.key_filename, "look_for_keys": False, "allow_agent": False}
    elif target.password is not None:
        auth = {"password": target.password, "look_for_keys": False, "allow_agent": False}
    else:
        auth = {}

    try:
        client.connect(
            target.host,
            port=target.port,
            username=target.user,
            timeout=CONNECT_TIMEOUT_SECONDS,
            banner_timeout=CONNECT_TIMEOUT_SECONDS,
            **auth,
        )
    except paramiko.AuthenticationException:
        client.close()
        message = f"SSH login as {target.user}@{target.host} was rejected."
        if target.user == "root" and target.password is not None:
            message += (
                " Most systems block root password logins (PermitRootLogin"
                " prohibit-password). Use a non-root sudo account, or --key."
            )
        raise SSHAuthError(message) from None
    except paramiko.SSHException as exc:
        client.close()
        raise ProvisionError(f"SSH connection to {target.host} failed: {exc}") from None
    except OSError as exc:
        client.close()
        raise ProvisionError(f"Could not reach {target.host}:{target.port}: {exc}") from None
    return client

def _run(client: paramiko.SSHClient, command: str, stdin_data: bytes | None = None,
         timeout: float | None = None) -> bytes:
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
    if server_key is not None:
        return server_key
    try:
        return ssh_keys.load_or_create_server_key()
    except ssh_keys.ServerKeyError as exc:
        raise ProvisionError(str(exc)) from None

def _token_dir_command(user: str, spec: InstallSpec, sudo_password: str | None) -> str:
    """Create the token directory owned by ``user`` (needs sudo once), so later
    rotations as that user can replace the token without sudo.

    -S reads the password from stdin; -k ignores cached sudo credentials so the
    password is always consumed; -n (no password) only works with NOPASSWD.
    Root skips sudo entirely.
    """
    command = f"install -d -m 700 -o {shlex.quote(user)} {shlex.quote(_token_dir(spec))}"
    if user == "root":
        return command
    sudo = "sudo -S -k -p ''" if sudo_password else "sudo -n"
    return f"{sudo} {command}"

def authorized_key_command() -> str:
    """Append the public key from stdin to ~/.ssh/authorized_keys, once."""
    return (
        "umask 077 && mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
        'key=$(cat) && (grep -qxF -- "$key" ~/.ssh/authorized_keys || '
        "printf '%s\\n' \"$key\" >> ~/.ssh/authorized_keys)"
    )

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

def _host_for_provisioning(connection, host_id: int) -> dict:
    """Look up an active host's address, SSH port and SSH user, or raise ProvisionError."""
    row = connection.execute(
        "SELECT host_ip, ssh_port, ssh_username FROM hosts WHERE host_id = %s AND is_active",
        (host_id,),
    ).fetchone()
    if row is None:
        raise ProvisionError(f"Host {host_id} does not exist or is inactive.")
    return row

def _server_key_target(connection, host_id: int, server_key: paramiko.PKey | None,
                       not_set_up_message: str) -> tuple[dict, SSHTarget]:
    """The host row, and a login as its recorded SSH user with the server key."""
    host = _host_for_provisioning(connection, host_id)
    if not host["ssh_username"]:
        raise ProvisionError(not_set_up_message)
    target = SSHTarget(host["host_ip"], host["ssh_port"], host["ssh_username"],
                       pkey=_load_server_key(server_key))
    return host, target

def provision_host(connection, host_id: int, *, ssh_user: str, password: str | None = None, key_filename: str | None = None,
                   spec: InstallSpec = InstallSpec(), server_key: paramiko.PKey | None = None,
                   use_server_key: bool = False,
) -> None:
    """First-time setup: install the server key and a token. Refuses if one already exists.

    ``password`` is the account's password on the host: used to log in (unless
    ``key_filename`` is given) and for sudo, then discarded.

    ``use_server_key`` logs in with the server key itself, which must already be
    in the account's authorized_keys (the dashboard flow, where the admin
    installed it by hand). The key isn't added again or re-checked afterwards.
    """
    password = password or None
    if password is not None and "\n" in password:
        raise ProvisionError("Password must not contain a newline.")

    host = _host_for_provisioning(connection, host_id)
    active = connection.execute(
        "SELECT count(*) AS n FROM host_tokens "
        "WHERE host_id = %s AND NOT is_revoked "
        "AND (expires_at IS NULL OR expires_at > now())",
        (host_id,),
    ).fetchone()["n"]
    if active:
        raise ProvisionError(f"Host {host_id} already has an active token. Use rotate instead.")

    server_key = _load_server_key(server_key)
    if use_server_key:
        admin = SSHTarget(host["host_ip"], host["ssh_port"], ssh_user, pkey=server_key)
    else:
        admin = SSHTarget(host["host_ip"], host["ssh_port"], ssh_user,
                          password=None if key_filename else password, key_filename=key_filename)
    try:
        token = issue_token(connection, host_id)
        client = _connect(admin)
        try:
            is_root = ssh_user == "root"
            sudo_stdin = f"{password}\n".encode() if password and not is_root else b""
            try:
                _run(client, _token_dir_command(ssh_user, spec, password), stdin_data=sudo_stdin)
            except ProvisionError:
                if is_root:
                    raise
                raise ProvisionError(
                    f"sudo failed for {ssh_user} on {host['host_ip']}. The account needs "
                    "sudo rights, and the password must be correct."
                ) from None
            if not use_server_key:
                _run(client, authorized_key_command(),
                     stdin_data=ssh_keys.public_key_line(server_key).encode())
            _install_token(client, token, spec)
        finally:
            client.close()

        if not use_server_key:
            # Prove the newly added key works before recording it.
            _connect(SSHTarget(host["host_ip"], host["ssh_port"], ssh_user, pkey=server_key)).close()
        connection.execute("UPDATE hosts SET ssh_username = %s WHERE host_id = %s", (ssh_user, host_id))
    except Exception:
        connection.rollback()
        raise
    connection.commit()

def rotate_host_token(connection, host_id: int, *, spec: InstallSpec = InstallSpec(),
                      server_key: paramiko.PKey | None = None,
) -> None:
    """Issue a new token and install it using the server key. The old tokens are
    revoked only after the new one is confirmed on the host."""
    _, target = _server_key_target(connection, host_id, server_key,
                                   f"Host {host_id} has not been set up yet. Run grant first.")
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

def provision_or_rotate(connection, host_id: int, *, spec: InstallSpec = InstallSpec(),
                        server_key: paramiko.PKey | None = None,
) -> None:
    """The dashboard's "Provision token" button.

    A host that was never set up gets a grant as root, logging in with the
    server key (the admin installed its public half on the host by hand). A
    host that was already set up gets a rotate.
    """
    if _host_for_provisioning(connection, host_id)["ssh_username"]:
        rotate_host_token(connection, host_id, spec=spec, server_key=server_key)
        return
    try:
        provision_host(connection, host_id, ssh_user="root", spec=spec,
                       server_key=server_key, use_server_key=True)
    except SSHAuthError as exc:
        raise SSHAuthError(
            f"{exc} Add the RootMap public key to root's ~/.ssh/authorized_keys on the host."
        ) from None

def _head_url(client: paramiko.SSHClient) -> str:
    """The API URL the host should report to: ROOTMAP_PUBLIC_URL if set, otherwise
    this server's address on the SSH connection plus the API port."""
    configured = os.environ.get("ROOTMAP_PUBLIC_URL")
    if configured:
        return configured.rstrip("/")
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
    host, target = _server_key_target(connection, host_id, server_key,
                                      f"Host {host_id} has no token yet. Provision a token first.")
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
