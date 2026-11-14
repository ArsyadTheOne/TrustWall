import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db import database
from backend.app.core import auth as auth_core
from backend.app.api import auth as auth_api


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "auth_registration_test.db")
    monkeypatch.setattr(
        auth_core,
        "JWT_SECRET",
        "trustwall-test-secret-at-least-32-bytes-long",
    )
    monkeypatch.setattr(
        auth_api,
        "JWT_SECRET",
        "trustwall-test-secret-at-least-32-bytes-long",
    )
    monkeypatch.setattr(auth_api, "email_service_configured", lambda: True)

    sent_messages = []
    monkeypatch.setattr(
        auth_api,
        "send_password_reset_email",
        lambda recipient, code: sent_messages.append((recipient, code)),
    )

    with TestClient(app) as client:
        yield client, sent_messages


def register_payload(**overrides):
    payload = {
        "username": "new_trustwall_user",
        "email": "new.user@gmail.com",
        "password": "SecurePassword123!",
        "password_confirmation": "SecurePassword123!",
    }
    payload.update(overrides)
    return payload


def test_register_creates_viewer_account_with_email(auth_client):
    client, _ = auth_client

    response = client.post(
        "/api/v1/auth/register",
        json=register_payload(),
    )

    assert response.status_code == 201
    assert response.json()["success"] is True

    login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "new.user@gmail.com",
            "password": "SecurePassword123!",
        },
    )

    assert login.status_code == 200
    assert login.json()["user"]["email"] == "new.user@gmail.com"
    assert login.json()["user"]["role"] == "viewer"


def test_registration_rejects_duplicate_email(auth_client):
    client, _ = auth_client
    first = client.post("/api/v1/auth/register", json=register_payload())
    second = client.post(
        "/api/v1/auth/register",
        json=register_payload(username="another_username"),
    )

    assert first.status_code == 201
    assert second.status_code == 409


def test_registration_cannot_assign_security_role(auth_client):
    client, _ = auth_client
    payload = register_payload(role="security")

    response = client.post("/api/v1/auth/register", json=payload)

    assert response.status_code == 422


def test_password_reset_code_changes_password_and_revokes_old_session(auth_client):
    client, sent_messages = auth_client

    created = client.post(
        "/api/v1/auth/register",
        json=register_payload(),
    )
    assert created.status_code == 201

    old_login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "new_trustwall_user",
            "password": "SecurePassword123!",
        },
    )
    assert old_login.status_code == 200
    old_token = old_login.json()["access_token"]

    request = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "new.user@gmail.com"},
    )
    assert request.status_code == 200
    assert len(sent_messages) == 1

    recipient, code = sent_messages[0]
    assert recipient == "new.user@gmail.com"
    assert len(code) == 6

    reset = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "email": "new.user@gmail.com",
            "code": code,
            "password": "AnotherSecurePass456!",
            "password_confirmation": "AnotherSecurePass456!",
        },
    )
    assert reset.status_code == 200

    old_session = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {old_token}"},
    )
    assert old_session.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "new.user@gmail.com",
            "password": "AnotherSecurePass456!",
        },
    )
    assert new_login.status_code == 200


def test_password_reset_rejects_wrong_code(auth_client):
    client, sent_messages = auth_client
    client.post("/api/v1/auth/register", json=register_payload())
    client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "new.user@gmail.com"},
    )
    actual_code = sent_messages[0][1]
    wrong_code = f"{(int(actual_code) + 1) % 1_000_000:06d}"

    response = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "email": "new.user@gmail.com",
            "code": wrong_code,
            "password": "AnotherSecurePass456!",
            "password_confirmation": "AnotherSecurePass456!",
        },
    )

    assert response.status_code == 400



def test_admin_can_manage_roles_and_viewer_cannot(auth_client):
    client, _ = auth_client
    from backend.app.core.auth import hash_password
    from backend.app.db.database import get_connection
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash, role, is_active,
                token_version, created_at, updated_at
            )
            VALUES (?, ?, ?, 'admin', 1, 0, ?, ?)
            """,
            ("test_admin", "admin@example.com", hash_password("AdminPassword123!"), now, now),
        )
        conn.commit()

    admin_login = client.post(
        "/api/v1/auth/login",
        json={"username": "test_admin", "password": "AdminPassword123!"},
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    created = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "username": "managed_security",
            "email": "security@example.com",
            "password": "SecurityPassword123!",
            "role": "security",
        },
    )
    assert created.status_code == 201

    users = client.get("/api/v1/auth/users", headers=admin_headers)
    assert users.status_code == 200
    assert any(item["username"] == "managed_security" for item in users.json()["items"])

    viewer = client.post(
        "/api/v1/auth/register",
        json=register_payload(username="public_viewer", email="viewer@example.com"),
    )
    assert viewer.status_code == 201

    viewer_login = client.post(
        "/api/v1/auth/login",
        json={"username": "public_viewer", "password": "SecurePassword123!"},
    )
    viewer_headers = {
        "Authorization": f"Bearer {viewer_login.json()['access_token']}"
    }
    forbidden = client.get("/api/v1/auth/users", headers=viewer_headers)
    assert forbidden.status_code == 403

    updated = client.patch(
        f"/api/v1/auth/users/{next(item['id'] for item in users.json()['items'] if item['username'] == 'managed_security')}",
        headers=admin_headers,
        json={"role": "viewer"},
    )
    assert updated.status_code == 200


def test_admin_cannot_remove_last_active_admin(auth_client):
    client, _ = auth_client
    from backend.app.core.auth import hash_password
    from backend.app.db.database import get_connection
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash, role, is_active,
                token_version, created_at, updated_at
            )
            VALUES (?, ?, ?, 'admin', 1, 0, ?, ?)
            """,
            ("sole_admin", "sole.admin@example.com", hash_password("AdminPassword123!"), now, now),
        )
        admin_id = cursor.lastrowid
        conn.commit()

    login = client.post(
        "/api/v1/auth/login",
        json={"username": "sole_admin", "password": "AdminPassword123!"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    response = client.patch(
        f"/api/v1/auth/users/{admin_id}",
        headers=headers,
        json={"is_active": False},
    )
    assert response.status_code == 400



def test_login_rate_limits_repeated_failed_attempts(auth_client, monkeypatch):
    client, _ = auth_client
    monkeypatch.setattr(auth_api, "LOGIN_IP_LIMIT", 100)
    monkeypatch.setattr(auth_api, "LOGIN_IDENTITY_LIMIT", 2)

    payload = {
        "username": "unknown_rate_limited_user",
        "password": "IncorrectPassword123!",
    }
    first = client.post("/api/v1/auth/login", json=payload)
    second = client.post("/api/v1/auth/login", json=payload)
    blocked = client.post("/api/v1/auth/login", json=payload)

    assert first.status_code == 401
    assert second.status_code == 401
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0
    assert "Terlalu banyak percobaan" in blocked.json()["detail"]


def test_registration_rate_limits_repeated_email_requests(auth_client, monkeypatch):
    client, _ = auth_client
    monkeypatch.setattr(auth_api, "REGISTER_IP_LIMIT", 100)
    monkeypatch.setattr(auth_api, "REGISTER_IDENTITY_LIMIT", 1)

    first = client.post(
        "/api/v1/auth/register",
        json=register_payload(),
    )
    second = client.post(
        "/api/v1/auth/register",
        json=register_payload(username="another_rate_limited_user"),
    )

    assert first.status_code == 201
    assert second.status_code == 429
