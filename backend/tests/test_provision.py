"""SSH provisioning. paramiko is replaced by a fake, so no real SSH server is needed.

DB-backed tests use the `db` fixture (TEST_DATABASE_URL). The rest run anywhere.
"""

import hashlib
import threading

import paramiko
import pytest

from src.auth.auth import issue_token
from src.auth import authenticate, hash_token, ssh_keys
from src.auth import provision as prov
from src.auth.provision import (
    InstallSpec,
    ProvisionError,
    SSHTarget,
    _install_command,
    _token_dir_command,
    collect_host,
    provision_host,
    provision_or_rotate,
    rotate_host_token,
)

@pytest.fixture
def server_key(server_key_file):
    return ssh_keys.load_server_key(server_key_file)


class FakeSSHClient:
    """Stands in for paramiko.SSHClient. Class-level state is reset per test."""

    fail_sudo = False
    fail_install = False
    fail_key_login = False
    corrupt_hash = False
    hang_collect = False
    collect_status = 0
    collect_out = b"Report accepted (scan 7).\n"
    policy = None
    loaded_system_keys = False
    connects: list[dict] = []    # kwargs of every connect()
    commands: list[str] = []
    stdin: list[bytes] = []      # everything sent on stdin, in order
    tokens: list[bytes] = []     # what the token-install command received

    def load_system_host_keys(self):
        FakeSSHClient.loaded_system_keys = True

    def set_missing_host_key_policy(self, policy):
        FakeSSHClient.policy = policy

    def connect(self, hostname, **kwargs):
        FakeSSHClient.connects.append({"hostname": hostname, **kwargs})
        if FakeSSHClient.fail_key_login:
            raise paramiko.AuthenticationException("denied")

    def get_transport(self):
        return _Transport()

    def exec_command(self, command, **kwargs):
        FakeSSHClient.commands.append(command)
        if command.startswith("ROOTMAP_HEAD_URL="): return self._session(FakeSSHClient.collect_status, out=FakeSSHClient.collect_out, err=b"rootmap-collect: not found", finished=not FakeSSHClient.hang_collect)
        if command.startswith("sudo"): return self._session(1 if FakeSSHClient.fail_sudo else 0, on_stdin=None, err=b"Sorry, try again.")
        if command.startswith("install -d"): return self._session(0)
        if command.startswith("umask 077 && cat"):
            status = 1 if FakeSSHClient.fail_install else 0
            return self._session(status, on_stdin=FakeSSHClient.tokens.append, err=b"permission denied")
        if command.startswith("sha256sum"):
            content = FakeSSHClient.tokens[-1] if FakeSSHClient.tokens else b""
            digest = "0" * 64 if FakeSSHClient.corrupt_hash else hashlib.sha256(content).hexdigest()
            return self._session(0, out=f"{digest}\n".encode())
        raise AssertionError(f"unexpected command: {command}")

    @staticmethod
    def _session(status, on_stdin=None, out=b"", err=b"", finished=True):
        stdin = _Stream(_Channel(status), on_write=on_stdin)
        stdout = _Stream(_Channel(status, finished=finished), data=out)
        return stdin, stdout, _Stream(_Channel(0), data=err if status else b"")

    def close(self):
        pass

class _Transport:
    class sock:
        @staticmethod
        def getsockname():
            return ("10.0.0.1", 50000)

class _Channel:
    def __init__(self, status, finished=True):
        self._status = status
        self.status_event = threading.Event()  # set when the remote command has exited
        if finished:
            self.status_event.set()
        self.closed = False

    def recv_exit_status(self):
        return self._status

    def shutdown_write(self):
        pass

    def close(self):
        self.closed = True

class _Stream:
    def __init__(self, channel, data=b"", on_write=None):
        self.channel = channel
        self._data = data
        self._on_write = on_write

    def write(self, data):
        FakeSSHClient.stdin.append(data)
        if self._on_write:
            self._on_write(data)

    def read(self):
        return self._data

@pytest.fixture
def fake_ssh(monkeypatch):
    FakeSSHClient.fail_sudo = False
    FakeSSHClient.fail_install = False
    FakeSSHClient.fail_key_login = False
    FakeSSHClient.corrupt_hash = False
    FakeSSHClient.hang_collect = False
    FakeSSHClient.collect_status = 0
    FakeSSHClient.collect_out = b"Report accepted (scan 7).\n"
    FakeSSHClient.policy = None
    FakeSSHClient.loaded_system_keys = False
    FakeSSHClient.connects = []
    FakeSSHClient.commands = []
    FakeSSHClient.stdin = []
    FakeSSHClient.tokens = []
    monkeypatch.setattr(prov.paramiko, "SSHClient", FakeSSHClient)
    return FakeSSHClient

def add_host(conn, *, active=True) -> int:
    host_id = conn.execute(
        """
        INSERT INTO hosts (host_name, host_ip, collection_interval, is_active)
        VALUES ('web01', '10.0.0.5', 300, %s) RETURNING host_id
        """,
        (active,),
    ).fetchone()["host_id"]
    conn.commit()

    return host_id

def token_count(conn, host_id) -> int:
    return conn.execute(
        "SELECT count(*) AS n FROM host_tokens WHERE host_id = %s", (host_id,)
    ).fetchone()["n"]

def ssh_username(conn, host_id):
    return conn.execute(
        "SELECT ssh_username FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()["ssh_username"]

def grant(conn, host_id, server_key, **kw):
    kw.setdefault("ssh_user", "admin")
    provision_host(conn, host_id, server_key=server_key, **kw)

# --- SSH safety (no DB) ------------------------------------------------------
def test_host_keys_are_checked_and_unknown_keys_rejected(fake_ssh, server_key):
    prov._connect(SSHTarget("10.0.0.5", 22, "admin", pkey=server_key))

    assert fake_ssh.loaded_system_keys is True
    assert isinstance(fake_ssh.policy, paramiko.RejectPolicy)
    assert not isinstance(fake_ssh.policy, paramiko.AutoAddPolicy)

def test_login_uses_only_the_rootmap_key(fake_ssh, server_key):
    prov._connect(SSHTarget("10.0.0.5", 22, "admin", pkey=server_key))

    kwargs = fake_ssh.connects[0]
    assert kwargs["pkey"] is server_key
    assert kwargs["look_for_keys"] is False and kwargs["allow_agent"] is False
    assert "password" not in kwargs and "key_filename" not in kwargs

def test_rejected_login_says_where_the_key_goes(fake_ssh, server_key):
    fake_ssh.fail_key_login = True

    with pytest.raises(prov.SSHAuthError, match="admin's ~/.ssh/authorized_keys"):
        prov._connect(SSHTarget("10.0.0.5", 22, "admin", pkey=server_key))

def test_target_repr_hides_the_key(server_key):
    text = repr(SSHTarget("10.0.0.5", 22, "admin", pkey=server_key))

    assert server_key.get_base64() not in text

def test_install_command_is_atomic_and_private():
    cmd = _install_command(InstallSpec())

    assert cmd.startswith("umask 077 && ")
    assert "chmod 600 /etc/rootmap/token.tmp" in cmd
    assert cmd.endswith("mv /etc/rootmap/token.tmp /etc/rootmap/token")

def test_token_dir_is_created_with_passwordless_sudo_and_owned_by_the_ssh_user():
    assert _token_dir_command("admin", InstallSpec()) == (
        "sudo -n install -d -m 700 -o admin /etc/rootmap"
    )

def test_root_creates_token_dir_without_sudo():
    assert _token_dir_command("root", InstallSpec()) == (
        "install -d -m 700 -o root /etc/rootmap"
    )

@pytest.mark.parametrize(
    "path",
    ["/etc/rootmap/../shadow", "/etc/x;rm -rf /", "relative/token", "/tmp/$(whoami)"],
)
def test_unsafe_token_paths_are_rejected(path):
    with pytest.raises(ProvisionError):
        _install_command(InstallSpec(token_path=path))

# --- grant (DB) --------------------------------------------------------------
@pytest.mark.db
def test_grant_installs_token_and_stores_only_its_hash(db, fake_ssh, server_key):
    host_id = add_host(db)

    grant(db, host_id, server_key)

    token = fake_ssh.tokens[-1].decode()
    stored = db.execute(
        "SELECT token_hash FROM host_tokens WHERE host_id = %s", (host_id,)
    ).fetchall()
    assert [r["token_hash"] for r in stored] == [hash_token(token)]
    assert authenticate(db, token) is not None

@pytest.mark.db
def test_grant_logs_in_once_with_the_server_key_and_records_ssh_user(db, fake_ssh, server_key):
    host_id = add_host(db)

    grant(db, host_id, server_key)

    (conn,) = fake_ssh.connects
    assert conn["username"] == "admin" and conn["pkey"] is server_key
    assert fake_ssh.commands[0] == "sudo -n install -d -m 700 -o admin /etc/rootmap"
    assert not any("authorized_keys" in cmd for cmd in fake_ssh.commands)
    assert ssh_username(db, host_id) == "admin"

@pytest.mark.db
def test_sudo_failure_stops_before_anything_is_installed(db, fake_ssh, server_key):
    host_id = add_host(db)
    fake_ssh.fail_sudo = True

    with pytest.raises(ProvisionError, match="admin on 10.0.0.5 needs passwordless sudo"):
        grant(db, host_id, server_key)

    assert fake_ssh.tokens == []
    assert token_count(db, host_id) == 0
    assert ssh_username(db, host_id) != "admin"

@pytest.mark.db
def test_failed_install_leaves_no_token_behind(db, fake_ssh, server_key):
    host_id = add_host(db)
    fake_ssh.fail_install = True

    with pytest.raises(ProvisionError):
        grant(db, host_id, server_key)

    assert token_count(db, host_id) == 0

@pytest.mark.db
def test_hash_mismatch_leaves_no_token_behind(db, fake_ssh, server_key):
    host_id = add_host(db)
    fake_ssh.corrupt_hash = True

    with pytest.raises(ProvisionError, match="does not match"):
        grant(db, host_id, server_key)

    assert token_count(db, host_id) == 0

@pytest.mark.db
def test_failed_key_login_rolls_back(db, fake_ssh, server_key):
    host_id = add_host(db)
    fake_ssh.fail_key_login = True

    with pytest.raises(ProvisionError, match="was rejected. Add the RootMap public key"):
        grant(db, host_id, server_key)

    assert fake_ssh.commands == []
    assert token_count(db, host_id) == 0
    assert ssh_username(db, host_id) != "admin"

@pytest.mark.db
def test_root_grant_skips_sudo(db, fake_ssh, server_key):
    host_id = add_host(db)

    provision_host(db, host_id, server_key=server_key)  # ssh_user defaults to root

    assert fake_ssh.commands[0] == "install -d -m 700 -o root /etc/rootmap"
    assert ssh_username(db, host_id) == "root"

@pytest.mark.db
def test_missing_server_key_is_a_clear_error(db, fake_ssh, tmp_path, monkeypatch):
    monkeypatch.setenv("ROOTMAP_SSH_KEY", str(tmp_path / "missing"))
    host_id = add_host(db)

    with pytest.raises(ProvisionError, match="install_backend.sh"):
        provision_host(db, host_id)

    assert not (tmp_path / "missing").exists()  # not generated on the fly
    assert fake_ssh.connects == []

@pytest.mark.db
def test_grant_refuses_when_an_active_token_exists(db, fake_ssh, server_key):
    host_id = add_host(db)
    grant(db, host_id, server_key)

    with pytest.raises(ProvisionError, match="rotate"):
        grant(db, host_id, server_key)

@pytest.mark.db
def test_grant_reactivates_a_deactivated_host(db, fake_ssh, server_key):
    host_id = add_host(db, active=False)

    grant(db, host_id, server_key)

    assert db.execute(
        "SELECT is_active FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()["is_active"] is True
    assert token_count(db, host_id) == 1

@pytest.mark.db
def test_failed_grant_leaves_a_deactivated_host_inactive(db, fake_ssh, server_key):
    host_id = add_host(db, active=False)
    fake_ssh.fail_key_login = True

    with pytest.raises(ProvisionError):
        grant(db, host_id, server_key)

    assert db.execute(
        "SELECT is_active FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()["is_active"] is False

@pytest.mark.db
def test_discovered_host_is_refused(db, fake_ssh, server_key):
    host_id = db.execute(
        "INSERT INTO hosts (host_ip, discovered, is_active) VALUES ('10.0.0.9', TRUE, FALSE) "
        "RETURNING host_id"
    ).fetchone()["host_id"]
    db.commit()

    with pytest.raises(ProvisionError, match="inactive"):
        grant(db, host_id, server_key)

    assert fake_ssh.connects == []

# --- rotate (DB) -------------------------------------------------------------
@pytest.mark.db
def test_rotate_needs_a_granted_host(db, fake_ssh, server_key):
    host_id = add_host(db)

    with pytest.raises(ProvisionError, match="Run grant first"):
        rotate_host_token(db, host_id, server_key=server_key)

@pytest.mark.db
def test_rotate_uses_server_key_and_stored_user(db, fake_ssh, server_key):
    host_id = add_host(db)
    grant(db, host_id, server_key)
    fake_ssh.connects.clear()

    rotate_host_token(db, host_id, server_key=server_key)

    (conn,) = fake_ssh.connects
    assert conn["username"] == "admin" and conn["pkey"] is server_key
    assert "password" not in conn

@pytest.mark.db
def test_rotation_keeps_old_token_until_new_one_is_installed(db, fake_ssh, server_key):
    host_id = add_host(db)
    grant(db, host_id, server_key)
    old_token = fake_ssh.tokens[-1].decode()

    fake_ssh.corrupt_hash = True
    with pytest.raises(ProvisionError):
        rotate_host_token(db, host_id, server_key=server_key)
    assert authenticate(db, old_token) is not None  # still valid: rotation failed

    fake_ssh.corrupt_hash = False
    rotate_host_token(db, host_id, server_key=server_key)
    new_token = fake_ssh.tokens[-1].decode()

    assert authenticate(db, old_token) is None
    assert authenticate(db, new_token) is not None
    assert new_token != old_token

# --- dashboard: provision token (DB) -----------------------------------------
@pytest.mark.db
def test_dashboard_provision_grants_as_root_with_the_server_key(db, fake_ssh, server_key):
    host_id = add_host(db)

    provision_or_rotate(db, host_id, server_key=server_key)

    (conn,) = fake_ssh.connects  # one login: the key was installed by hand, nothing to re-check
    assert conn["username"] == "root" and conn["pkey"] is server_key
    assert "password" not in conn and "key_filename" not in conn
    assert not any(cmd.startswith("sudo") for cmd in fake_ssh.commands)
    assert not any("authorized_keys" in cmd for cmd in fake_ssh.commands)
    assert ssh_username(db, host_id) == "root"
    assert authenticate(db, fake_ssh.tokens[-1].decode()) is not None

@pytest.mark.db
def test_dashboard_provision_rotates_a_host_that_is_already_set_up(db, fake_ssh, server_key):
    host_id = add_host(db)
    provision_or_rotate(db, host_id, server_key=server_key)
    old_token = fake_ssh.tokens[-1].decode()

    provision_or_rotate(db, host_id, server_key=server_key)

    assert authenticate(db, old_token) is None
    assert authenticate(db, fake_ssh.tokens[-1].decode()) is not None

@pytest.mark.db
def test_dashboard_provision_explains_a_missing_key(db, fake_ssh, server_key):
    host_id = add_host(db)
    fake_ssh.fail_key_login = True

    with pytest.raises(ProvisionError, match="was rejected. Add the RootMap public key"):
        provision_or_rotate(db, host_id, server_key=server_key)
    assert token_count(db, host_id) == 0

# --- dashboard: collect now (DB) ---------------------------------------------
def give_token(conn, host_id):
    """Mark a host as provisioned: it has an active token."""
    issue_token(conn, host_id)
    conn.commit()

@pytest.mark.db
def test_collect_needs_a_provisioned_host(db, fake_ssh, server_key):
    host_id = add_host(db)

    with pytest.raises(ProvisionError, match="Provision a token first"):
        collect_host(db, host_id, server_key=server_key)

@pytest.mark.db
def test_collect_runs_the_collector_with_the_head_url(db, fake_ssh, server_key, monkeypatch):
    monkeypatch.delenv("ROOTMAP_PUBLIC_URL", raising=False)
    monkeypatch.delenv("ROOTMAP_API_PORT", raising=False)
    host_id = add_host(db)
    give_token(db, host_id)

    result = collect_host(db, host_id, server_key=server_key)

    (conn,) = fake_ssh.connects
    assert conn["username"] == "root" and conn["pkey"] is server_key
    assert fake_ssh.commands == [
        "ROOTMAP_HEAD_URL=http://10.0.0.1:2005 ROOTMAP_ALLOW_INSECURE=1 rootmap-collect"
    ]
    assert result == {"scan_id": 7, "message": "Report accepted (scan 7)."}

@pytest.mark.db
def test_collect_uses_the_configured_public_url(db, fake_ssh, server_key, monkeypatch):
    monkeypatch.setenv("ROOTMAP_PUBLIC_URL", "https://rootmap.lab/")
    host_id = add_host(db)
    give_token(db, host_id)

    collect_host(db, host_id, server_key=server_key)

    assert fake_ssh.commands[0].startswith("ROOTMAP_HEAD_URL=https://rootmap.lab ")

@pytest.mark.db
def test_collect_explains_a_missing_collector(db, fake_ssh, server_key):
    host_id = add_host(db)
    give_token(db, host_id)
    fake_ssh.collect_status = 127

    with pytest.raises(ProvisionError, match="install_client.sh"):
        collect_host(db, host_id, server_key=server_key)

@pytest.mark.db
def test_collect_surfaces_the_collector_error(db, fake_ssh, server_key):
    host_id = add_host(db)
    give_token(db, host_id)
    fake_ssh.collect_status = 1

    with pytest.raises(ProvisionError, match="exit 1"):
        collect_host(db, host_id, server_key=server_key)

@pytest.mark.db
def test_collect_gives_up_on_a_hung_collector(db, fake_ssh, server_key, monkeypatch):
    monkeypatch.setattr(prov, "COLLECT_TIMEOUT_SECONDS", 0.01)
    host_id = add_host(db)
    give_token(db, host_id)
    fake_ssh.hang_collect = True

    with pytest.raises(ProvisionError, match="timed out after 0.01s"):
        collect_host(db, host_id, server_key=server_key)