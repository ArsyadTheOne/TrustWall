import json
import pytest

from datetime import datetime, timezone
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db import database
from backend.app.core import auth as auth_core
from pwdlib import PasswordHash


@pytest.fixture
def client(tmp_path, monkeypatch):

    monkeypatch.setattr(
        database,
        "DB_PATH",
        tmp_path / "dashboard_test.db"
    )

    monkeypatch.setattr(
        auth_core,
        "JWT_SECRET",
        "trustwall-test-secret-at-least-32-bytes-long"
    )

    monkeypatch.setattr(
        auth_core,
        "ACCESS_TOKEN_MINUTES",
        30
    )

    with TestClient(app) as test_client:

        hasher = PasswordHash.recommended()
        now = datetime.now(timezone.utc).isoformat()

        with database.get_connection() as conn:

            for username, role, password in [
                ("viewer_test", "viewer", "ViewerPass123!"),
                ("security_test", "security", "SecurityPass123!")
            ]:

                conn.execute("""
                    INSERT INTO users (
                        username,
                        password_hash,
                        role,
                        is_active,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, 1, ?, ?)
                """, (
                    username,
                    hasher.hash(password),
                    role,
                    now,
                    now
                ))

            conn.commit()

        login_response = test_client.post(
            "/api/v1/auth/login",
            json={
                "username": "viewer_test",
                "password": "ViewerPass123!"
            }
        )

        assert login_response.status_code == 200

        token = login_response.json()["access_token"]

        test_client.headers.update({
            "Authorization": f"Bearer {token}"
        })

        yield test_client


def insert_event(
    event_id,
    event_type,
    source_type="LIVE",
    sensor_id="sensor-test-001"
):

    received_at = (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )

    raw_event = {
        "event_type": event_type,
        "timestamp": received_at,
        "src_ip": "192.168.8.141",
        "src_port": 12345,
        "dest_ip": "1.1.1.1",
        "dest_port": 443,
        "proto": "TCP"
    }

    if event_type == "alert":
        raw_event["alert"] = {
            "signature": "Test Security Alert",
            "severity": 2,
            "category": "Test"
        }

    with database.get_connection() as conn:

        conn.execute("""
            INSERT OR IGNORE INTO event_batches (
                batch_id,
                sensor_id,
                source_type,
                first_received_at,
                last_received_at,
                declared_event_count
            )
            VALUES (?, ?, ?, ?, ?, 1)
        """, (
            "batch-" + sensor_id,
            sensor_id,
            source_type,
            received_at,
            received_at
        ))

        conn.execute("""
            INSERT INTO network_events (
                event_id,
                batch_id,
                source_type,
                sensor_id,
                event_time,
                received_at,
                event_type,
                src_ip,
                src_port,
                dest_ip,
                dest_port,
                proto,
                raw_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            "batch-" + sensor_id,
            source_type,
            sensor_id,
            received_at,
            received_at,
            event_type,
            "192.168.8.141",
            12345,
            "1.1.1.1",
            443,
            "TCP",
            json.dumps(raw_event)
        ))

        conn.commit()


def test_dashboard_summary_empty(client):

    response = client.get(
        "/api/v1/dashboard/summary"
    )

    assert response.status_code == 200
    assert response.json()["summary"]["total_events"] == 0


def test_dashboard_summary_with_events(client):

    insert_event("event-001", "alert")
    insert_event("event-002", "dns")

    response = client.get(
        "/api/v1/dashboard/summary"
    )

    data = response.json()

    assert response.status_code == 200
    assert data["summary"]["total_events"] == 2
    assert data["summary"]["total_alerts"] == 1


def test_get_events(client):

    insert_event("event-003", "alert")
    insert_event("event-004", "dns")

    response = client.get("/api/v1/events")

    assert response.status_code == 200
    assert response.json()["pagination"]["total"] == 1


def test_event_filter(client):

    insert_event("event-005", "alert")
    insert_event("event-006", "dns")

    response = client.get(
        "/api/v1/events",
        params={"event_type": "dns"}
    )

    assert response.status_code == 200
    assert response.json()["pagination"]["total"] == 1


def test_get_alerts(client):

    insert_event("event-007", "alert")
    insert_event("event-008", "dns")

    security_login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "security_test",
            "password": "SecurityPass123!"
        }
    )

    assert security_login.status_code == 200

    security_token = security_login.json()["access_token"]

    response = client.get(
        "/api/v1/alerts",
        headers={
            "Authorization": f"Bearer {security_token}"
        }
    )

    assert response.status_code == 200
    assert response.json()["pagination"]["total"] == 1

    alert = response.json()["items"][0]

    assert alert["alert"]["signature"] == "Test Security Alert"


def test_get_sensors(client):

    insert_event("event-009", "dns")

    response = client.get("/api/v1/sensors")

    assert response.status_code == 200
    assert response.json()["total_sensors"] == 1
    assert response.json()["items"][0]["status"] == "online"


def test_system_health(client):

    insert_event("event-010", "alert")

    response = client.get(
        "/api/v1/system/health"
    )

    data = response.json()

    assert response.status_code == 200
    assert data["status"] == "healthy"
    assert data["database"] == "connected"
    assert data["metrics"]["total_events"] == 1
    assert data["metrics"]["total_alerts"] == 1


def test_event_pagination(client):

    insert_event("event-011", "dns")
    insert_event("event-012", "tls")

    response = client.get(
        "/api/v1/events",
        params={"limit": 1, "offset": 0}
    )

    assert response.status_code == 200
    assert len(response.json()["items"]) == 1
    assert response.json()["pagination"]["total"] == 2


# =========================================================
# AUTHENTICATION AND RBAC TESTS
# =========================================================

def test_dashboard_requires_authentication(client):

    client.headers.pop("Authorization", None)

    response = client.get(
        "/api/v1/dashboard/summary"
    )

    assert response.status_code == 401


def test_viewer_cannot_access_alerts(client):

    response = client.get("/api/v1/alerts")

    assert response.status_code == 403


def test_viewer_events_exclude_alert_details(client):

    insert_event("rbac-alert-001", "alert")
    insert_event("rbac-dns-001", "dns")

    response = client.get("/api/v1/events")

    assert response.status_code == 200

    items = response.json()["items"]

    assert all(item["event_type"] != "alert" for item in items)


def test_login_rejects_wrong_password(client):

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "viewer_test",
            "password": "wrong-password"
        }
    )

    assert response.status_code == 401


def test_auth_profile(client):

    response = client.get("/api/v1/auth/me")

    assert response.status_code == 200
    assert response.json()["user"]["role"] == "viewer"


def test_logout_revokes_access_token(client):

    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 200

    profile = client.get("/api/v1/auth/me")

    assert profile.status_code == 401
