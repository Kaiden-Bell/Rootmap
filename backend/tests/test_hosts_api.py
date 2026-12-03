"""Host management API tests."""

import pytest
from fastapi.testclient import TestClient

from main import app

pytestmark = pytest.mark.db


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


def test_duplicate_host_returns_a_clear_conflict(db):
    with TestClient(app) as client:
        response = client.post(
            "/api/hosts",
            json={
                "hostname": "web01",
                "ip": "10.0.0.1",
                "operating_system": "Ubuntu",
                "os_release": "24.04",
            },
        )

        assert response.status_code == 201

        duplicate = client.post(
            "/api/hosts",
            json={
                "hostname": "web01",
                "ip": "10.0.0.2",
                "operating_system": "Ubuntu",
                "os_release": "24.04",
            },
        )

    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == (
        "A host with this hostname is already registered."
    )


def test_host_can_be_updated(db):
    host_id = add_host(db)
    db.commit()

    with TestClient(app) as client:
        response = client.put(
            f"/api/hosts/{host_id}",
            json={
                "hostname": "web02",
                "ip": "10.0.0.2",
                "operating_system": "Debian",
                "os_release": "13",
                "subnet_mask": 24,
            },
        )

    assert response.status_code == 200
    assert response.json()["hostname"] == "web02"
    assert response.json()["operating_system"] == "Debian"
    assert response.json()["subnet_mask"] == 24


@pytest.mark.parametrize(
    ("hostname", "ip", "detail"),
    [
        ("db01", "10.0.0.3", "A host with this hostname is already registered."),
        ("web02", "10.0.0.2", "A host with this IP address is already registered."),
    ],
)
def test_updating_host_to_duplicate_hostname_or_ip_returns_conflict(
    db, hostname, ip, detail
):
    host_id = add_host(db)
    add_host(db, name="db01", ip="10.0.0.2")
    db.commit()

    with TestClient(app) as client:
        response = client.put(
            f"/api/hosts/{host_id}",
            json={
                "hostname": hostname,
                "ip": ip,
                "operating_system": "Ubuntu",
                "os_release": "24.04",
            },
        )

    assert response.status_code == 409
    assert response.json()["detail"] == detail


def test_updating_missing_host_returns_not_found(db):
    with TestClient(app) as client:
        response = client.put(
            "/api/hosts/999999",
            json={
                "hostname": "web02",
                "ip": "10.0.0.2",
                "operating_system": "Ubuntu",
                "os_release": "24.04",
            },
        )

    assert response.status_code == 404
    assert response.json()["detail"] == "Host not found."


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
