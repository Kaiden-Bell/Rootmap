"""User management API tests."""

import pytest
from fastapi.testclient import TestClient

from main import app, password_matches

pytestmark = pytest.mark.db


def test_user_management_requires_a_completed_admin_login(db):
    with TestClient(app) as client:
        unauthenticated = client.get("/api/users")
        login = client.post(
            "/api/login",
            json={"username": "Admin", "password": "Password"},
        )
        first_login = client.get(
            "/api/users",
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )

    assert unauthenticated.status_code == 401
    assert first_login.status_code == 403


def test_admin_can_create_users_with_admin_access_and_forced_password_change(
    db, admin_headers
):
    with TestClient(app) as client:
        headers = admin_headers(client)
        response = client.post(
            "/api/users",
            json={"username": "teammate"},
            headers=headers,
        )

    assert response.status_code == 201
    created = response.json()
    assert created["username"] == "teammate"
    row = db.execute(
        "SELECT password_hash, role_name, must_change_pw "
        "FROM users WHERE username = 'teammate'"
    ).fetchone()
    assert password_matches("Password", row["password_hash"])
    assert row["role_name"] == "admin"
    assert row["must_change_pw"] is True


def test_duplicate_usernames_return_conflict(db, admin_headers):
    with TestClient(app) as client:
        headers = admin_headers(client)
        client.post("/api/users", json={"username": "teammate"}, headers=headers)
        duplicate = client.post(
            "/api/users",
            json={"username": "teammate"},
            headers=headers,
        )

    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "A user with this username already exists."


def test_user_can_change_their_own_username_and_keep_their_session(db, admin_headers):
    with TestClient(app) as client:
        headers = admin_headers(client)
        changed = client.patch(
            "/api/users/me",
            json={"username": "root-admin"},
            headers=headers,
        )
        listing = client.get("/api/users", headers=headers)

    assert changed.status_code == 200
    assert changed.json()["username"] == "root-admin"
    assert {user["username"] for user in listing.json()} == {"root-admin"}


def test_restart_does_not_recreate_renamed_admin(db, admin_headers):
    with TestClient(app) as client:
        headers = admin_headers(client)
        assert client.patch(
            "/api/users/me", json={"username": "root-admin"}, headers=headers
        ).status_code == 200

    with TestClient(app) as client:
        users = client.get("/api/users", headers=headers).json()
        assert [user["username"] for user in users] == ["root-admin"]


def test_restart_does_not_recreate_deleted_admin(db, admin_headers):
    with TestClient(app) as client:
        headers = admin_headers(client)
        created = client.post(
            "/api/users", json={"username": "teammate"}, headers=headers
        ).json()
        assert client.post(
            "/api/change-password",
            json={
                "username": "teammate",
                "current_password": "Password",
                "new_password": "new-password",
            },
        ).status_code == 200
        token = client.post(
            "/api/login", json={"username": "teammate", "password": "new-password"}
        ).json()["access_token"]
        other_headers = {"Authorization": f"Bearer {token}"}
        admin_id = db.execute(
            "SELECT user_id FROM users WHERE username = 'Admin'"
        ).fetchone()["user_id"]
        assert (
            client.delete(f"/api/users/{admin_id}", headers=other_headers).status_code
            == 200
        )

    with TestClient(app) as client:
        assert client.get("/api/users", headers=other_headers).json() == [created]


def test_logout_revokes_only_the_current_session(db, admin_headers):
    with TestClient(app) as client:
        headers = admin_headers(client)
        other_headers = admin_headers(client)
        assert client.post("/api/logout", headers=headers).status_code == 200
        assert client.get("/api/users", headers=headers).status_code == 401
        assert client.get("/api/users", headers=other_headers).status_code == 200
        assert client.post("/api/logout", headers=headers).status_code == 401


def test_user_cannot_change_their_username_to_an_existing_one(db, admin_headers):
    with TestClient(app) as client:
        headers = admin_headers(client)
        client.post("/api/users", json={"username": "teammate"}, headers=headers)
        response = client.patch(
            "/api/users/me",
            json={"username": "teammate"},
            headers=headers,
        )

    assert response.status_code == 409
    assert response.json()["detail"] == "A user with this username already exists."


def test_user_must_provide_the_current_password_to_change_it(db):
    with TestClient(app) as client:
        rejected = client.post(
            "/api/change-password",
            json={
                "username": "Admin",
                "current_password": "incorrect",
                "new_password": "new-password",
            },
        )
        accepted = client.post(
            "/api/change-password",
            json={
                "username": "Admin",
                "current_password": "Password",
                "new_password": "new-password",
            },
        )
        login = client.post(
            "/api/login",
            json={"username": "Admin", "password": "new-password"},
        )

    assert rejected.status_code == 401
    assert rejected.json()["detail"] == "Current password is incorrect."
    assert accepted.status_code == 200
    assert login.status_code == 200
    assert login.json()["must_change_password"] is False


def test_admin_can_list_users_and_remove_other_users_but_not_themselves(
    db, admin_headers
):
    with TestClient(app) as client:
        headers = admin_headers(client)
        created = client.post(
            "/api/users",
            json={"username": "teammate"},
            headers=headers,
        ).json()

        listing = client.get("/api/users", headers=headers)
        remove_self = client.delete(
            f"/api/users/{listing.json()[0]['id']}",
            headers=headers,
        )
        removed = client.delete(f"/api/users/{created['id']}", headers=headers)

    assert listing.status_code == 200
    assert {user["username"] for user in listing.json()} == {"Admin", "teammate"}
    assert all(set(user) == {"id", "username"} for user in listing.json())
    assert remove_self.status_code == 409
    assert remove_self.json()["detail"] == "You cannot remove your own account."
    assert removed.status_code == 200
    assert db.execute(
        "SELECT count(*) AS total FROM users WHERE username = 'teammate'"
    ).fetchone()["total"] == 0
