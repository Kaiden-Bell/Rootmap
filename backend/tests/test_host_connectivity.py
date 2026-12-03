"""Host SSH reachability checks."""

import asyncio
import socket

import main


def test_ssh_port_status_reports_open_and_closed_ports():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    try:
        assert asyncio.run(main.ssh_port_status("127.0.0.1", port)) == "online"
    finally:
        listener.close()

    assert asyncio.run(main.ssh_port_status("127.0.0.1", port)) == "offline"


def test_concurrent_requests_share_a_bounded_probe_limit(monkeypatch):
    async def run():
        active = 0
        peak = 0

        async def probe(_ip, _port):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return "online"

        monkeypatch.setattr(main, "ssh_port_status", probe)
        main.app.state.connectivity_semaphore = asyncio.Semaphore(
            main.CONNECTIVITY_CONCURRENCY
        )
        hosts = [{"ip": "127.0.0.1", "ssh_port": 22}] * main.CONNECTIVITY_CONCURRENCY
        first, second = await asyncio.gather(
            main.hosts_with_connectivity(hosts), main.hosts_with_connectivity(hosts)
        )
        assert peak == main.CONNECTIVITY_CONCURRENCY
        assert all(host["connection_status"] == "online" for host in first + second)

    asyncio.run(run())
