"""Host management API tests."""

import pytest
from fastapi.testclient import TestClient

import main
from main import app
from src.auth import authenticate, issue_token
from src.auth.provision import ProvisionError

pytestmark = pytest.mark.db

@pytest.fixture(autouse=True)
def no_real_ssh_probes(monkeypatch):
    async def offline(_ip, _port):
        return "offline"
    monkeypatch.setattr("main.ssh_port_status", offline)

def add_host(conn, name="web01", ip="10.0.0.1"):
    return conn.execute(
        """
        INSERT INTO hosts (host_ip, host_name, operating_system, os_release)
        VALUES (%s, %s, 'Ubuntu', '24.04')
        RETURNING host_id
        """,
        (ip, name),
    ).fetchone()["host_id"]


def test_host_list_includes_current_ssh_connectivity(db, monkeypatch):
    add_host(db)
    db.commit()

    async def online(_ip, _port):
        return "online"

    monkeypatch.setattr("main.ssh_port_status", online)

    with TestClient(app) as client:
        response = client.get("/api/hosts")

    assert response.status_code == 200
    assert response.json()[0]["connection_status"] == "online"


def test_duplicate_ip_returns_a_clear_conflict(db):
    body = {"ssh_username": "root", "ip": "10.0.0.1"}

    with TestClient(app) as client:
        first = client.post("/api/hosts", json=body)
        duplicate = client.post("/api/hosts", json=body)

    assert first.status_code == 201
    assert first.json()["ip"] == "10.0.0.1"
    assert first.json()["hostname"] is None  # filled in by the first report
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "A host with this IP address is already registered."

def test_enrolling_a_discovered_host_promotes_it(db):
    host_id = db.execute(
        "INSERT INTO hosts (host_ip, discovered) VALUES ('10.0.0.7', TRUE) RETURNING host_id"
    ).fetchone()["host_id"]
    db.commit()

    with TestClient(app) as client:
        response = client.post("/api/hosts", json={"ssh_username": "deploy", "ip": "10.0.0.7"})

    assert response.status_code == 201
    assert response.json()["id"] == host_id  # same row, so its edges are kept
    assert response.json()["ssh_username"] == "deploy"

def test_host_can_be_updated(db):
    host_id = add_host(db)
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body("deploy", "10.0.0.2"))

    assert response.status_code == 200
    assert response.json()["ip"] == "10.0.0.2"
    assert response.json()["ssh_username"] == "deploy"

def test_updating_host_to_a_duplicate_ip_returns_conflict(db):
    host_id = add_host(db)
    add_host(db, name="db01", ip="10.0.0.2")
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body(ip="10.0.0.2"))

    assert response.status_code == 409
    assert response.json()["detail"] == "A host with this IP address is already registered."

def test_updating_missing_host_returns_not_found(db):
    with TestClient(app) as client:
        response = client.put("/api/hosts/999999", json=_edit_body(ip="10.0.0.2"))

    assert response.status_code == 404
    assert response.json()["detail"] == "Host not found."

def test_changing_host_ip_revokes_tokens(db):
    host_id = add_host(db)
    db.execute("UPDATE hosts SET ssh_username = 'admin' WHERE host_id = %s", (host_id,))
    token = issue_token(db, host_id)
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body("admin", "10.0.0.9"))

    assert response.status_code == 200
    assert authenticate(db, token) is None
    row = db.execute("SELECT host_ip, ssh_username FROM hosts WHERE host_id = %s", (host_id,)).fetchone()
    assert row == {"host_ip": "10.0.0.9", "ssh_username": "admin"}

def test_editing_host_without_ip_change_keeps_token(db):
    host_id = add_host(db)
    token = issue_token(db, host_id)
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body("deploy"))

    assert response.status_code == 200
    assert authenticate(db, token) is not None
    assert db.execute(
        "SELECT ssh_username FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()["ssh_username"] == "deploy"

def test_removing_host_deletes_all_related_data(db, admin_headers):
    host_id = add_host(db)
    scan_id = db.execute(
        "INSERT INTO scans (status, host_id) VALUES ('completed', %s) "
        "RETURNING scan_id",
        (host_id,),
    ).fetchone()["scan_id"]
    script_id = db.execute(
        """
        INSERT INTO scripts (script_name, script_path, script_version, script_type)
        VALUES ('inventory', '/scripts/inventory', '1', 'collection')
        RETURNING script_id
        """
    ).fetchone()["script_id"]
    db.execute(
        """
        INSERT INTO scan_scripts (scan_id, script_id, execution_status)
        VALUES (%s, %s, 'completed')
        """,
        (scan_id, script_id),
    )
    service_ids = [
        db.execute(
            "INSERT INTO services (service_name, service_type, host_id) "
            "VALUES (%s, 'web', %s) RETURNING service_id",
            (name, host_id),
        ).fetchone()["service_id"]
        for name in ("nginx", "postgres")
    ]
    dependency_id = db.execute(
        """
        INSERT INTO dependencies (source_service_id, target_service_id)
        VALUES (%s, %s)
        RETURNING dependency_id
        """,
        service_ids,
    ).fetchone()["dependency_id"]
    db.execute(
        """
        INSERT INTO evidence (dependency_id, scan_id, source_type)
        VALUES (%s, %s, 'test')
        """,
        (dependency_id, scan_id),
    )
    db.execute(
        "INSERT INTO host_tokens (host_id, token_hash) VALUES (%s, 'test-token')",
        (host_id,),
    )
    db.commit()

    with TestClient(app) as client:
        headers = admin_headers(client)
        response = client.delete(f"/api/hosts/{host_id}", headers=headers)

    assert response.status_code == 200
    assert response.json() == {"message": "Host removed."}
    for table in (
        "hosts",
        "scans",
        "scan_scripts",
        "services",
        "dependencies",
        "evidence",
        "host_tokens",
    ):
        total = db.execute(f"SELECT count(*) AS total FROM {table}").fetchone()["total"]
        assert total == 0
    assert db.execute("SELECT count(*) AS total FROM scripts").fetchone()["total"] == 1


def test_removing_missing_host_requires_admin_and_returns_not_found(
    db, admin_headers
):
    with TestClient(app) as client:
        unauthorized = client.delete("/api/hosts/999999")
        headers = admin_headers(client)
        response = client.delete("/api/hosts/999999", headers=headers)

    assert unauthorized.status_code == 401
    assert response.status_code == 404
    assert response.json()["detail"] == "Host not found."


def test_deactivating_host_preserves_related_services(db):
    host_id = add_host(db)
    db.execute(
        "INSERT INTO services (service_name, service_type, host_id) "
        "VALUES ('nginx', 'web', %s)",
        (host_id,),
    )
    db.commit()

    with TestClient(app) as client:
        response = client.patch(
            f"/api/hosts/{host_id}/status",
            json={"is_active": False},
        )

    assert response.status_code == 200
    assert response.json()["is_active"] is False
    assert db.execute(
        "SELECT count(*) AS total FROM services WHERE host_id = %s",
        (host_id,),
    ).fetchone()["total"] == 1

def test_deactivated_host_can_be_reactivated(db):
    host_id = add_host(db)
    db.commit()

    with TestClient(app) as client:
        client.patch(
            f"/api/hosts/{host_id}/status",
            json={"is_active": False},
        )
        response = client.patch(
            f"/api/hosts/{host_id}/status",
            json={"is_active": True},
        )

    assert response.status_code == 200
    assert response.json()["is_active"] is True

def _edit_body(ssh_username="root", ip="10.0.0.1"):
    return {"ssh_username": ssh_username, "ip": ip}

def test_deactivating_host_revokes_its_tokens(db):
    host_id = add_host(db)
    token = issue_token(db, host_id)
    db.commit()

    with TestClient(app) as client:
        client.patch(f"/api/hosts/{host_id}/status", json={"is_active": False})
        client.patch(f"/api/hosts/{host_id}/status", json={"is_active": True})

    # Reactivating must not bring the old token back.
    assert authenticate(db, token) is None
    assert db.execute(
        "SELECT bool_and(is_revoked) AS all_revoked FROM host_tokens WHERE host_id = %s",
        (host_id,),
    ).fetchone()["all_revoked"] is True

def test_changing_host_ip_revokes_tokens_and_clears_ssh_user(db):
    host_id = add_host(db)
    db.execute("UPDATE hosts SET ssh_username = 'admin' WHERE host_id = %s", (host_id,))
    token = issue_token(db, host_id)
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body(ip="10.0.0.9"))

    assert response.status_code == 200
    assert authenticate(db, token) is None
    assert db.execute(
        "SELECT ssh_username FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()["ssh_username"] is None

def test_editing_host_without_ip_change_keeps_token(db):
    host_id = add_host(db)
    db.execute("UPDATE hosts SET ssh_username = 'admin' WHERE host_id = %s", (host_id,))
    token = issue_token(db, host_id)
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body(hostname="web02"))

    assert response.status_code == 200
    assert authenticate(db, token) is not None
    assert db.execute(
        "SELECT ssh_username FROM hosts WHERE host_id = %s", (host_id,)
    ).fetchone()["ssh_username"] == "admin"

def test_failed_ip_change_keeps_token(db):
    host_id = add_host(db)
    add_host(db, name="db01", ip="10.0.0.2")
    token = issue_token(db, host_id)
    db.commit()

    with TestClient(app) as client:
        response = client.put(f"/api/hosts/{host_id}", json=_edit_body(ip="10.0.0.2"))

    assert response.status_code == 409
    assert authenticate(db, token) is not None

def test_hosts_include_their_ssh_user(db):
    host_id = add_host(db)
    db.execute("UPDATE hosts SET ssh_username = 'root' WHERE host_id = %s", (host_id,))
    db.commit()

    with TestClient(app) as client:
        response = client.get("/api/hosts")

    assert response.json()[0]["ssh_username"] == "root"

def test_ssh_key_route_returns_the_public_key(db, server_key_file, monkeypatch):
    monkeypatch.setenv("ROOTMAP_SSH_KEY", str(server_key_file))

    with TestClient(app) as client:
        response = client.get("/api/ssh-key")

    assert response.status_code == 200
    body = response.json()
    assert body["public_key"].startswith("ssh-ed25519 ")
    assert body["public_key"].endswith(" rootmap-head")
    assert body["fingerprint"].startswith("SHA256:")
    assert body["path"] == str(server_key_file)

def test_ssh_key_route_does_not_create_a_missing_key(db, tmp_path, monkeypatch):
    path = tmp_path / "id_ed25519"
    monkeypatch.setenv("ROOTMAP_SSH_KEY", str(path))

    with TestClient(app) as client:
        response = client.get("/api/ssh-key")

    assert response.status_code == 500
    assert "install_backend.sh" in response.json()["detail"]
    assert not path.exists()

def test_provision_token_route_returns_the_updated_host(db, monkeypatch):
    host_id = add_host(db)
    db.commit()

    def fake_provision(connection, provisioned_id):
        connection.execute(
            "UPDATE hosts SET ssh_username = 'root' WHERE host_id = %s", (provisioned_id,)
        )

    monkeypatch.setattr(main, "provision_or_rotate", fake_provision)
    with TestClient(app) as client:
        response = client.post(f"/api/hosts/{host_id}/token")

    assert response.status_code == 200
    assert response.json()["id"] == host_id
    assert response.json()["ssh_username"] == "root"

def test_provision_token_route_reports_ssh_errors(db, monkeypatch):
    host_id = add_host(db)
    db.commit()

    def failing_provision(connection, provisioned_id):
        raise ProvisionError("SSH login as root@10.0.0.1 was rejected.")

    monkeypatch.setattr(main, "provision_or_rotate", failing_provision)
    with TestClient(app) as client:
        response = client.post(f"/api/hosts/{host_id}/token")

    assert response.status_code == 400
    assert response.json()["detail"] == "SSH login as root@10.0.0.1 was rejected."

def test_collect_route_returns_the_scan(db, monkeypatch):
    host_id = add_host(db)
    db.commit()

    monkeypatch.setattr(
        main,
        "collect_host",
        lambda connection, collected_id: {"scan_id": 4, "message": "Report accepted (scan 4)."},
    )
    with TestClient(app) as client:
        response = client.post(f"/api/hosts/{host_id}/collect")

    assert response.status_code == 200
    assert response.json() == {"scan_id": 4, "message": "Report accepted (scan 4)."}

def test_collect_route_reports_errors(db, monkeypatch):
    host_id = add_host(db)
    db.commit()

    def failing_collect(connection, collected_id):
        raise ProvisionError(f"Host {collected_id} has no token yet. Provision a token first.")

    monkeypatch.setattr(main, "collect_host", failing_collect)
    with TestClient(app) as client:
        response = client.post(f"/api/hosts/{host_id}/collect")

    assert response.status_code == 400
    assert "Provision a token first" in response.json()["detail"]