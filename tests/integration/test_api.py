
import pytest

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db import database
from backend.app.api import routes


# =========================================================
# TEST CONFIGURATION
# =========================================================

TEST_TOKEN = "trustwall-test-token-123456789"


# =========================================================
# TEST CLIENT FIXTURE
# =========================================================

@pytest.fixture
def client(tmp_path, monkeypatch):

    # Menggunakan database sementara
    test_db_path = tmp_path / "trustwall_api_test.db"

    monkeypatch.setattr(
        database,
        "DB_PATH",
        test_db_path
    )

    # Menggunakan token khusus pengujian
    monkeypatch.setattr(
        routes,
        "INGEST_TOKEN",
        TEST_TOKEN
    )

    monkeypatch.setattr(
        routes,
        "MAX_BATCH_SIZE",
        100
    )

    # Menjalankan FastAPI beserta lifespan
    with TestClient(app) as test_client:
        yield test_client


# =========================================================
# TEST DATA FACTORY
# =========================================================

def create_event(
    event_id="api-event-001"
):

    return {
        "event_id": event_id,
        "raw_event": {
            "event_type": "alert",
            "timestamp": "2026-11-10T10:00:00Z",
            "src_ip": "192.0.2.10",
            "src_port": 12345,
            "dest_ip": "198.51.100.20",
            "dest_port": 443,
            "proto": "TCP"
        }
    }


def create_payload(
    batch_id="api-batch-001",
    sensor_id="api-sensor-001",
    source_type="SAMPLE",
    events=None
):

    if events is None:
        events = [create_event()]

    return {
        "batch_id": batch_id,
        "sensor_id": sensor_id,
        "source_type": source_type,
        "events": events
    }


def auth_headers(token=TEST_TOKEN):

    return {
        "Authorization": f"Bearer {token}"
    }


# =========================================================
# BASIC ENDPOINT TESTS
# =========================================================

def test_root_endpoint(client):

    response = client.get("/")

    assert response.status_code == 200

    data = response.json()

    assert data["application"] == "Trustwall"
    assert data["status"] == "running"


def test_health_endpoint(client):

    response = client.get("/health")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "healthy"
    assert data["database"] == "connected"


# =========================================================
# AUTHENTICATION TESTS
# =========================================================

def test_missing_token_rejected(client):

    response = client.post(
        "/api/v1/events/batch",
        json=create_payload()
    )

    assert response.status_code == 401


def test_invalid_token_rejected(client):

    response = client.post(
        "/api/v1/events/batch",
        json=create_payload(),
        headers=auth_headers("wrong-token")
    )

    assert response.status_code == 401


def test_invalid_auth_scheme_rejected(client):

    response = client.post(
        "/api/v1/events/batch",
        json=create_payload(),
        headers={
            "Authorization": "Basic invalid-token"
        }
    )

    assert response.status_code == 401


# =========================================================
# EVENT INGESTION TESTS
# =========================================================

def test_accept_event_and_store_in_database(client):

    payload = create_payload()

    response = client.post(
        "/api/v1/events/batch",
        json=payload,
        headers=auth_headers()
    )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["accepted"] == 1
    assert data["duplicate"] == 0

    # Memeriksa penyimpanan SQLite
    with database.get_connection() as conn:

        event = conn.execute(
            """
            SELECT *
            FROM network_events
            WHERE event_id = ?
            """,
            ("api-event-001",)
        ).fetchone()

    assert event is not None
    assert event["source_type"] == "SAMPLE"
    assert event["sensor_id"] == "api-sensor-001"


def test_duplicate_event_returns_duplicate(client):

    payload = create_payload()

    first_response = client.post(
        "/api/v1/events/batch",
        json=payload,
        headers=auth_headers()
    )

    second_response = client.post(
        "/api/v1/events/batch",
        json=payload,
        headers=auth_headers()
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    assert first_response.json()["accepted"] == 1
    assert second_response.json()["duplicate"] == 1


# =========================================================
# BATCH CONFLICT TESTS
# =========================================================

def test_batch_conflict_returns_409(client):

    first_payload = create_payload(
        batch_id="shared-api-batch",
        sensor_id="sensor-001"
    )

    second_payload = create_payload(
        batch_id="shared-api-batch",
        sensor_id="sensor-002",
        events=[
            create_event("api-event-002")
        ]
    )

    first_response = client.post(
        "/api/v1/events/batch",
        json=first_payload,
        headers=auth_headers()
    )

    second_response = client.post(
        "/api/v1/events/batch",
        json=second_payload,
        headers=auth_headers()
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 409


# =========================================================
# REQUEST VALIDATION TESTS
# =========================================================

def test_invalid_source_type_returns_422(client):

    payload = create_payload(
        source_type="UNKNOWN"
    )

    response = client.post(
        "/api/v1/events/batch",
        json=payload,
        headers=auth_headers()
    )

    assert response.status_code == 422


def test_empty_events_returns_422(client):

    payload = create_payload(
        events=[]
    )

    response = client.post(
        "/api/v1/events/batch",
        json=payload,
        headers=auth_headers()
    )

    assert response.status_code == 422


def test_batch_limit_returns_413(client, monkeypatch):

    # Batas khusus untuk pengujian
    monkeypatch.setattr(
        routes,
        "MAX_BATCH_SIZE",
        1
    )

    payload = create_payload(
        events=[
            create_event("limit-event-001"),
            create_event("limit-event-002")
        ]
    )

    response = client.post(
        "/api/v1/events/batch",
        json=payload,
        headers=auth_headers()
    )

    assert response.status_code == 413
