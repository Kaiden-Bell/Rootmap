"""Host management API tests."""

import pytest
from fastapi.testclient import TestClient

from main import app
from src.auth import authenticate, issue_token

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


def _edit_body(hostname="web01", ip="10.0.0.1"):
    return {
        "hostname": hostname,
        "ip": ip,
        "operating_system": "Ubuntu",
        "os_release": "24.04",
    }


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
