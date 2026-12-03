"""Shared fixtures.

Tests marked `db` talk to a real Postgres. Point DATABASE_URL at any
database you don't mind us creating a temporary schema in, e.g.

    export DATABASE_URL="postgresql://postgres:postgres@localhost:5432/postgres"

Each test gets its own throwaway schema (created from schema.sql and dropped
afterwards), so your real tables are never touched. If DATABASE_URL is
not set, the `db` tests are skipped.
"""

import os
import uuid

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg import sql
from psycopg.conninfo import make_conninfo

from src.db.connection import get_connection
from src.db.init_db import init_db


@pytest.fixture
def server_key_file(tmp_path):
    """A server key on disk, like the one install_backend.sh creates."""
    path = tmp_path / "id_ed25519"
    path.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return path


@pytest.fixture
def db(monkeypatch):
    """A connection to a fresh, isolated copy of the schema."""
    base_url = os.environ.get("DATABASE_URL")
    if not base_url:
        if os.environ.get("CI"):
            pytest.fail("DATABASE_URL must be set in CI")
        pytest.skip("DATABASE_URL not set")

    schema = f"test_{uuid.uuid4().hex[:12]}"
    admin = psycopg.connect(base_url, autocommit=True)

    try:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))

        url = make_conninfo(base_url, options=f"-c search_path={schema}")
        monkeypatch.setenv("DATABASE_URL", url)

        init_db()
        conn = get_connection()
        try:
            yield conn
        finally:
            conn.close()
    finally:
        admin.execute(
            sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema))
        )
        admin.close()


@pytest.fixture
def admin_headers(db):
    def create_headers(client):
        db.execute(
            "UPDATE users SET must_change_pw = FALSE WHERE username = 'Admin'"
        )
        db.commit()
        response = client.post(
            "/api/login",
            json={"username": "Admin", "password": "Password"},
        )
        assert response.status_code == 200
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    return create_headers
