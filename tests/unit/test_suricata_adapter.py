
import pytest

from backend.app.integrations.suricata.adapter import (
    generate_event_id,
    normalize_eve_event,
    build_event_batch
)


@pytest.fixture
def sample_eve_event():
    return {
        "timestamp": "2026-11-11T10:00:00+0000",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": 51514,
        "dest_ip": "192.168.1.20",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {
            "signature": "Example Network Alert",
            "severity": 2
        }
    }


def test_generate_event_id_is_deterministic(sample_eve_event):
    first = generate_event_id(
        "sensor-lab-001",
        sample_eve_event
    )

    second = generate_event_id(
        "sensor-lab-001",
        sample_eve_event
    )

    assert first == second


def test_generate_event_id_changes_with_sensor(sample_eve_event):
    first = generate_event_id(
        "sensor-lab-001",
        sample_eve_event
    )

    second = generate_event_id(
        "sensor-lab-002",
        sample_eve_event
    )

    assert first != second


def test_normalize_eve_event(sample_eve_event):
    result = normalize_eve_event(
        sample_eve_event,
        "sensor-lab-001"
    )

    assert result["event_id"].startswith("suricata-")
    assert result["raw_event"] == sample_eve_event
    assert result["raw_event"]["event_type"] == "alert"


def test_normalize_rejects_invalid_event():
    with pytest.raises(ValueError):
        normalize_eve_event(
            {"src_ip": "192.168.1.10"},
            "sensor-lab-001"
        )


def test_build_event_batch(sample_eve_event):
    result = build_event_batch(
        [sample_eve_event],
        "sensor-lab-001",
        "batch-suricata-test-001"
    )

    assert result["batch_id"] == "batch-suricata-test-001"
    assert result["sensor_id"] == "sensor-lab-001"
    assert result["source_type"] == "LIVE"
    assert len(result["events"]) == 1


def test_build_event_batch_rejects_empty_events():
    with pytest.raises(ValueError):
        build_event_batch(
            [],
            "sensor-lab-001",
            "batch-suricata-test-002"
        )


def test_build_event_batch_rejects_invalid_sensor():
    with pytest.raises(ValueError):
        build_event_batch(
            [{"event_type": "alert"}],
            "",
            "batch-suricata-test-003"
        )
