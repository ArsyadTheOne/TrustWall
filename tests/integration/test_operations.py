import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db import database
from backend.app.core import auth as auth_core
from backend.app.api import auth as auth_api


@pytest.fixture
def operations_client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "operations_test.db")
    secret = "trustwall-test-secret-at-least-32-bytes-long"
    monkeypatch.setattr(auth_core, "JWT_SECRET", secret)
    monkeypatch.setattr(auth_api, "JWT_SECRET", secret)

    with TestClient(app) as client:
        now = datetime.now(timezone.utc).isoformat()
        with database.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO users (
                    username, email, password_hash, role, is_active,
                    token_version, created_at, updated_at
                )
                VALUES (?, ?, ?, 'admin', 1, 0, ?, ?)
                """,
                (
                    "operations_admin",
                    "operations.admin@example.com",
                    auth_core.hash_password("OperationsAdmin123!"),
                    now,
                    now,
                ),
            )
            conn.commit()

        login = client.post(
            "/api/v1/auth/login",
            json={
                "username": "operations_admin",
                "password": "OperationsAdmin123!",
            },
        )
        assert login.status_code == 200
        admin_headers = {
            "Authorization": f"Bearer {login.json()['access_token']}"
        }
        yield client, admin_headers


def test_admin_audit_endpoint_records_login_and_registration(operations_client):
    client, headers = operations_client

    created = client.post(
        "/api/v1/auth/register",
        json={
            "username": "audit_viewer",
            "email": "audit.viewer@example.com",
            "password": "AuditViewerPassword123!",
            "password_confirmation": "AuditViewerPassword123!",
        },
    )
    assert created.status_code == 201

    response = client.get("/api/v1/admin/audit-logs", headers=headers)
    assert response.status_code == 200

    items = response.json()["items"]
    actions = [item["action"] for item in items]
    assert "auth.login_succeeded" in actions
    assert "auth.registered" in actions

    registration = next(item for item in items if item["action"] == "auth.registered")
    assert registration["actor_username"] == "audit_viewer"
    assert registration["details"]["role"] == "viewer"
    assert "ip_hash" not in registration


def test_audit_endpoint_is_admin_only(operations_client):
    client, _ = operations_client

    registered = client.post(
        "/api/v1/auth/register",
        json={
            "username": "ordinary_viewer",
            "email": "ordinary.viewer@example.com",
            "password": "OrdinaryViewerPassword123!",
            "password_confirmation": "OrdinaryViewerPassword123!",
        },
    )
    assert registered.status_code == 201

    login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "ordinary_viewer",
            "password": "OrdinaryViewerPassword123!",
        },
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.get("/api/v1/admin/audit-logs", headers=headers)
    assert response.status_code == 403


def test_retention_preview_is_read_only_and_counts_related_records(operations_client):
    client, headers = operations_client
    old_time = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    raw_event = {
        "event_type": "alert",
        "timestamp": old_time,
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.20",
        "proto": "TCP",
        "alert": {"signature": "Retention test", "severity": 2},
    }

    with database.get_connection() as conn:
        conn.execute(
            """
            INSERT INTO event_batches (
                batch_id, sensor_id, source_type,
                first_received_at, last_received_at, declared_event_count
            )
            VALUES (?, ?, 'LIVE', ?, ?, 1)
            """,
            ("old-retention-batch", "retention-sensor", old_time, old_time),
        )
        conn.execute(
            """
            INSERT INTO network_events (
                event_id, batch_id, source_type, sensor_id,
                event_time, received_at, event_type,
                src_ip, dest_ip, proto, raw_json
            )
            VALUES (?, ?, 'LIVE', ?, ?, ?, 'alert', ?, ?, 'TCP', ?)
            """,
            (
                "old-retention-event",
                "old-retention-batch",
                "retention-sensor",
                old_time,
                old_time,
                "192.0.2.10",
                "198.51.100.20",
                json.dumps(raw_event),
            ),
        )
        conn.execute(
            """
            INSERT INTO alert_workflow (
                event_id, status, created_at, updated_at
            )
            VALUES (?, 'resolved', ?, ?)
            """,
            ("old-retention-event", old_time, old_time),
        )
        conn.commit()

    response = client.get(
        "/api/v1/admin/maintenance/retention/preview",
        params={"days": 365, "source_type": "LIVE"},
        headers=headers,
    )
    assert response.status_code == 200
    report = response.json()
    assert report["mode"] == "dry_run_only"
    assert report["deletion_performed"] is False
    assert report["candidate_event_count"] == 1
    assert report["candidate_workflow_count"] == 1
    assert report["eligible_batch_count"] == 1

    with database.get_connection() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM network_events WHERE event_id = ?",
            ("old-retention-event",),
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM alert_workflow WHERE event_id = ?",
            ("old-retention-event",),
        ).fetchone()[0] == 1


def test_retention_preview_rejects_unsafe_or_invalid_policy(operations_client):
    client, headers = operations_client

    too_short = client.get(
        "/api/v1/admin/maintenance/retention/preview",
        params={"days": 7},
        headers=headers,
    )
    assert too_short.status_code == 422

    invalid_source = client.get(
        "/api/v1/admin/maintenance/retention/preview",
        params={"days": 365, "source_type": "UNKNOWN"},
        headers=headers,
    )
    assert invalid_source.status_code == 422


def test_admin_health_returns_system_metrics(operations_client):
    client, headers = operations_client
    response = client.get("/api/v1/system/health", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert data["database"] == "connected"
    assert "system" in data
    assert "cpu" in data["system"]
    assert "memory" in data["system"]
    assert "disk" in data["system"]
    assert "database" in data["system"]
    assert "collector" in data["system"]
    assert "services" in data["system"]
    assert "dashboard" in data["system"]["services"]
    assert "suricata" in data["system"]["services"]
    assert "ollama" in data["system"]["services"]



def test_alert_workflow_changes_are_audited(operations_client):
    client, headers = operations_client
    now = datetime.now(timezone.utc).isoformat()
    raw_event = {
        "event_type": "alert",
        "timestamp": now,
        "src_ip": "192.0.2.55",
        "dest_ip": "198.51.100.55",
        "proto": "TCP",
        "alert": {"signature": "Workflow audit test", "severity": 1},
    }

    with database.get_connection() as conn:
        conn.execute(
            """
            INSERT INTO event_batches (
                batch_id, sensor_id, source_type,
                first_received_at, last_received_at, declared_event_count
            ) VALUES (?, ?, 'LIVE', ?, ?, 1)
            """,
            ("workflow-audit-batch", "workflow-audit-sensor", now, now),
        )
        conn.execute(
            """
            INSERT INTO network_events (
                event_id, batch_id, source_type, sensor_id,
                event_time, received_at, event_type,
                src_ip, dest_ip, proto, raw_json
            ) VALUES (?, ?, 'LIVE', ?, ?, ?, 'alert', ?, ?, 'TCP', ?)
            """,
            (
                "workflow-audit-event", "workflow-audit-batch",
                "workflow-audit-sensor", now, now,
                "192.0.2.55", "198.51.100.55", json.dumps(raw_event),
            ),
        )
        conn.commit()

    updated = client.patch(
        "/api/v1/alerts/workflow-audit-event/workflow",
        headers=headers,
        json={
            "status": "investigating",
            "assigned_to": "analyst-01",
            "notes": "Triage started",
        },
    )
    assert updated.status_code == 200

    audit = client.get(
        "/api/v1/admin/audit-logs",
        params={"action": "security.alert_workflow_updated"},
        headers=headers,
    )
    assert audit.status_code == 200
    item = audit.json()["items"][0]
    assert item["resource_id"] == "workflow-audit-event"
    assert item["details"]["status_before"] == "new"
    assert item["details"]["status_after"] == "investigating"
    assert item["details"]["assigned_to_after"] == "analyst-01"
    assert item["details"]["notes_changed"] is True


def test_commander_supervised_mission_is_audited_and_read_only(operations_client, monkeypatch):
    from urllib.error import URLError
    from backend.app.api import commander as commander_api

    client, headers = operations_client
    now = datetime.now(timezone.utc).isoformat()
    raw_event = {
        "event_type": "alert",
        "timestamp": now,
        "src_ip": "192.0.2.81",
        "dest_ip": "198.51.100.81",
        "proto": "TCP",
        "alert": {"signature": "Supervised mission test", "severity": 1, "action": "allowed"},
    }

    with database.get_connection() as conn:
        conn.execute(
            """
            INSERT INTO event_batches (
                batch_id, sensor_id, source_type,
                first_received_at, last_received_at, declared_event_count
            ) VALUES (?, ?, 'LIVE', ?, ?, 3)
            """,
            ("commander-mission-batch", "commander-test-sensor", now, now),
        )
        conn.execute(
            """
            INSERT INTO network_events (
                event_id, batch_id, source_type, sensor_id,
                event_time, received_at, event_type,
                src_ip, dest_ip, proto, raw_json
            ) VALUES (?, ?, 'LIVE', ?, ?, ?, 'alert', ?, ?, 'TCP', ?)
            """,
            (
                "commander-mission-event", "commander-mission-batch",
                "commander-test-sensor", now, now,
                "192.0.2.81", "198.51.100.81", json.dumps(raw_event),
            ),
        )
        conn.execute(
            """
            INSERT INTO network_events (
                event_id, batch_id, source_type, sensor_id,
                event_time, received_at, event_type,
                src_ip, dest_ip, proto, raw_json
            ) VALUES (?, ?, 'LIVE', ?, ?, ?, 'flow', ?, ?, 'TCP', ?)
            """,
            (
                "commander-same-sensor-related", "commander-mission-batch",
                "commander-test-sensor", now, now,
                "192.0.2.81", "203.0.113.81",
                json.dumps({"event_type": "flow", "src_ip": "192.0.2.81", "dest_ip": "203.0.113.81"}),
            ),
        )
        conn.execute(
            """
            INSERT INTO network_events (
                event_id, batch_id, source_type, sensor_id,
                event_time, received_at, event_type,
                src_ip, dest_ip, proto, raw_json
            ) VALUES (?, ?, 'LIVE', ?, ?, ?, 'flow', ?, ?, 'TCP', ?)
            """,
            (
                "commander-other-sensor-related", "commander-mission-batch",
                "different-sensor", now, now,
                "192.0.2.81", "203.0.113.82",
                json.dumps({"event_type": "flow", "src_ip": "192.0.2.81", "dest_ip": "203.0.113.82"}),
            ),
        )
        conn.commit()

    monkeypatch.setattr(commander_api, "TRUSTWALL_AI_BASE_URL", "http://ollama.invalid")
    monkeypatch.setattr(commander_api, "TRUSTWALL_AI_MODEL", "qwen2.5:3b")
    monkeypatch.setattr(
        commander_api,
        "urlopen",
        lambda *args, **kwargs: (_ for _ in ()).throw(URLError("test model unavailable")),
    )

    response = client.post(
        "/api/v1/commander/investigate",
        headers=headers,
        json={"event_id": "commander-mission-event"},
    )
    assert response.status_code == 200
    result = response.json()
    assert result["execution_mode"] == "supervised_read_only"
    assert result["mission"]["status"] == "awaiting_human_review"
    assert result["mission"]["human_approval_required"] is True
    assert result["mission"]["network_action_performed"] is False
    assert result["network_agent_report"]["sensor_id"] == "commander-test-sensor"
    assert result["network_agent_report"]["related_event_count"] == 1
    assert [event["event_id"] for event in result["evidence"]["related_events_same_sensor_source_and_15_minute_window"]] == [
        "commander-same-sensor-related"
    ]
    assert result["mode"] == "evidence_fallback"
    assert [step["id"] for step in result["mission"]["steps"]] == [
        "agent_report", "event_correlation", "evidence_triage", "analyst_review"
    ]

    audit = client.get(
        "/api/v1/admin/audit-logs",
        params={"action": "security.commander_investigation_completed"},
        headers=headers,
    )
    assert audit.status_code == 200
    audit_item = audit.json()["items"][0]
    assert audit_item["resource_id"] == "commander-mission-event"
    assert audit_item["details"]["network_action_performed"] is False
    assert "192.0.2.81" not in json.dumps(audit_item)


def test_commander_filters_unsupported_verdict_sentences():
    from backend.app.api.commander import (
        _UNTRUSTED_VERDICT,
        _augment_short_factual_summary,
        _remove_unsupported_verdict_sentences,
    )

    raw = (
        "Severity: 3. Action: allowed. "
        "DNS query for supabase.co occurred. "
        "There are related events that do not require a security action."
    )
    cleaned = _remove_unsupported_verdict_sentences(raw)
    assert "Severity: 3." in cleaned
    assert "Action: allowed." in cleaned
    assert "DNS query for supabase.co occurred." in cleaned
    assert not _UNTRUSTED_VERDICT.search(cleaned)

    indonesian = _remove_unsupported_verdict_sentences(
        "Severity: 3. Terdapat event terkait yang tidak membutuhkan tindakan keamanan."
    )
    assert indonesian == "Severity: 3."
    assert not _UNTRUSTED_VERDICT.search(indonesian)

    augmented = _augment_short_factual_summary(indonesian, 3)
    assert "Jenis event: alert." in augmented
    assert "Event terkait pada sensor yang sama: 3." in augmented
    assert not _UNTRUSTED_VERDICT.search(augmented)

    action_verdict = _remove_unsupported_verdict_sentences(
        "Action: Keamanan tidak diperlukan. Jenis event: alert."
    )
    assert action_verdict == "Jenis event: alert."
    assert not _UNTRUSTED_VERDICT.search(action_verdict)
