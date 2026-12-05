"""GET /api/services: every service with the dependencies it needs, across hosts."""

import pytest
from fastapi.testclient import TestClient

from main import app

pytestmark = pytest.mark.db


def add_host(conn, name, ip, discovered=False):
    return conn.execute(
        "INSERT INTO hosts (host_ip, host_name, discovered) VALUES (%s, %s, %s) RETURNING host_id",
        (ip, name, discovered),
    ).fetchone()["host_id"]


def add_service(conn, host_id, name, service_type="systemd", port=None):
    return conn.execute(
        "INSERT INTO services (service_name, service_type, host_id, service_port)"
        " VALUES (%s, %s, %s, %s) RETURNING service_id",
        (name, service_type, host_id, port),
    ).fetchone()["service_id"]


def add_dependency(conn, source_id, target_id=None, target_host=None, target_port=None,
                   kind="database", protocol="postgresql", observed=False, configured=True):
    conn.execute(
        "INSERT INTO dependencies (source_service_id, target_service_id, target_host,"
        " target_port, kind, protocol, observed, configured)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (source_id, target_id, target_host, target_port, kind, protocol, observed, configured),
    )


@pytest.fixture
def graph(db):
    web = add_host(db, "web-01", "10.0.0.5")
    database = add_host(db, "db-02", "10.0.0.6")
    stray = add_host(db, None, "10.0.0.99", discovered=True)

    web_app = add_service(db, web, "web_app", port=8000)
    postgres = add_service(db, database, "postgresql", "listener", 5432)
    cache = add_service(db, stray, "redis", "unknown", 6379)
    lonely = add_service(db, database, "cron")

    add_dependency(db, web_app, postgres, "10.0.0.6", 5432, observed=True)
    add_dependency(db, web_app, cache, "10.0.0.99", 6379, kind="network", protocol="redis")
    add_dependency(db, web_app, target_host="queue.internal", target_port=5672,
                   kind="upstream", protocol="amqp")
    db.commit()
    return {"web_app": web_app, "postgres": postgres, "lonely": lonely, "cache": cache}


def test_requires_a_signed_in_admin(db):
    with TestClient(app) as client:
        response = client.get("/api/services")

    assert response.status_code == 401


def test_lists_services_with_their_dependencies(graph, admin_headers):
    with TestClient(app) as client:
        response = client.get("/api/services", headers=admin_headers(client))

    assert response.status_code == 200
    services = {s["service_name"]: s for s in response.json()}

    # Stub services on discovered hosts are targets only, not rows.
    assert set(services) == {"web_app", "postgresql", "cron"}
    assert [s["host"] for s in response.json()] == ["db-02", "db-02", "web-01"]

    web_app = services["web_app"]
    assert web_app["host"] == "web-01"
    assert web_app["service_port"] == 8000
    assert len(web_app["dependencies"]) == 3

    resolved = next(d for d in web_app["dependencies"] if d["target_service"] == "postgresql")
    assert resolved["target_service_id"] == graph["postgres"]
    assert resolved["target_host"] == "db-02"
    assert resolved["target_port"] == 5432
    assert resolved["kind"] == "database"
    assert resolved["observed"] is True
    assert resolved["target_is_discovered"] is False
    assert "source_service_id" not in resolved

    discovered = next(d for d in web_app["dependencies"] if d["target_service"] == "redis")
    assert discovered["target_host"] == "10.0.0.99"
    assert discovered["target_is_discovered"] is True

    unresolved = next(d for d in web_app["dependencies"] if d["target_service_id"] is None)
    assert unresolved["target_as_written"] == "queue.internal"
    assert unresolved["target_port"] == 5672
    assert unresolved["target_host"] is None
    assert unresolved["target_is_discovered"] is False

    assert services["cron"]["dependencies"] == []
    assert services["postgresql"]["dependencies"] == []
