"""Host SSH reachability checks."""

import asyncio
import socket

import paramiko

import main


class _FakeSSHClient:
    """Stands in for paramiko.SSHClient; records the login and can be told to fail it."""

    error: Exception | None = None
    logins: list[dict] = []

    def set_missing_host_key_policy(self, _policy):
        pass

    def connect(self, **kwargs):
        _FakeSSHClient.logins.append(kwargs)
        if _FakeSSHClient.error is not None:
            raise _FakeSSHClient.error

    def close(self):
        pass


def _fake_ssh(monkeypatch, error=None):
    _FakeSSHClient.error = error
    _FakeSSHClient.logins = []
    monkeypatch.setattr(main.paramiko, "SSHClient", _FakeSSHClient)
    return _FakeSSHClient


def test_successful_ssh_login_is_online(monkeypatch):
    fake = _fake_ssh(monkeypatch)

    assert asyncio.run(main.ssh_connection_status("10.0.0.5", 2222, "admin")) == "online"

    (login,) = fake.logins
    assert login["hostname"] == "10.0.0.5"
    assert login["port"] == 2222
    assert login["username"] == "admin"
    assert login["look_for_keys"] is False and login["allow_agent"] is False


def test_rejected_ssh_login_is_offline(monkeypatch):
    _fake_ssh(monkeypatch, error=paramiko.AuthenticationException("denied"))

    assert asyncio.run(main.ssh_connection_status("10.0.0.5", 22, "admin")) == "offline"


def test_closed_port_is_offline():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()

    assert asyncio.run(main.ssh_connection_status("127.0.0.1", port, "admin")) == "offline"


def test_concurrent_requests_share_a_bounded_probe_limit(monkeypatch):
    async def run():
        active = 0
        peak = 0

        async def probe(_ip, _port, _user):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return "online"

        monkeypatch.setattr(main, "ssh_connection_status", probe)
        main.app.state.connectivity_semaphore = asyncio.Semaphore(
            main.CONNECTIVITY_CONCURRENCY
        )
        hosts = [
            {"ip": "127.0.0.1", "ssh_port": 22, "ssh_username": "root"}
        ] * main.CONNECTIVITY_CONCURRENCY
        first, second = await asyncio.gather(
            main.hosts_with_connectivity(hosts), main.hosts_with_connectivity(hosts)
        )
        assert peak == main.CONNECTIVITY_CONCURRENCY
        assert all(host["connection_status"] == "online" for host in first + second)

    asyncio.run(run())
