
import pytest

from backend.app.db import database
from backend.app.schemas.events import EventBatchRequest

from backend.app.services.event_service import (
    BatchConflictError,
    normalize_ip,
    normalize_port,
    validate_timestamp,
    process_batch
)


# =========================================================
# DATABASE FIXTURE
# =========================================================

@pytest.fixture
def test_database(tmp_path, monkeypatch):

    test_db_path = tmp_path / "trustwall_test.db"

    monkeypatch.setattr(
        database,
        "DB_PATH",
        test_db_path
    )

    database.init_db()

    return test_db_path


# =========================================================
# TEST DATA FACTORY
# =========================================================

def create_test_event(
    event_id="test-event-001",
    src_ip="192.0.2.10",
    dest_ip="198.51.100.20",
    timestamp="2026-11-10T10:00:00Z"
):

    return {
        "event_id": event_id,
        "raw_event": {
            "event_type": "alert",
            "timestamp": timestamp,
            "src_ip": src_ip,
            "src_port": 12345,
            "dest_ip": dest_ip,
            "dest_port": 443,
            "proto": "TCP"
        }
    }


def create_test_batch(
    batch_id="test-batch-001",
    sensor_id="test-sensor-001",
    source_type="SAMPLE",
    events=None
):

    if events is None:
        events = [create_test_event()]

    return EventBatchRequest(
        batch_id=batch_id,
        sensor_id=sensor_id,
        source_type=source_type,
        events=events
    )


# =========================================================
# IP VALIDATION TESTS
# =========================================================

def test_normalize_ipv4(test_database):

    assert normalize_ip("192.168.1.1") == "192.168.1.1"


def test_normalize_ipv6(test_database):

    assert normalize_ip("2001:db8::1") == "2001:db8::1"


def test_normalize_invalid_ip(test_database):

    with pytest.raises(ValueError):
        normalize_ip("999.999.999.999")


def test_normalize_non_string_ip(test_database):

    with pytest.raises(ValueError):
        normalize_ip(12345)


# =========================================================
# PORT VALIDATION TESTS
# =========================================================

@pytest.mark.parametrize(
    "value, expected",
    [
        (0, 0),
        (80, 80),
        (443, 443),
        (65535, 65535),
        ("443", 443),
        ("080", 80)
    ]
)
def test_normalize_valid_port(
    test_database,
    value,
    expected
):

    assert normalize_port(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        -1,
        70000,
        80.5,
        True,
        False,
        "80.5",
        "abc",
        ""
    ]
)
def test_normalize_invalid_port(test_database, value):

    with pytest.raises(ValueError):
        normalize_port(value)


def test_normalize_null_port(test_database):

    assert normalize_port(None) is None


# =========================================================
# TIMESTAMP VALIDATION TESTS
# =========================================================

@pytest.mark.parametrize(
    "value",
    [
        "2026-11-10T10:00:00Z",
        "2026-11-10T10:00:00+07:00",
        "2026-11-10T03:00:00+00:00"
    ]
)
def test_validate_valid_timestamp(test_database, value):

    assert validate_timestamp(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "10-11-2026",
        "not-a-timestamp",
        "2026-11-10T10:00:00",
        "",
        12345
    ]
)
def test_validate_invalid_timestamp(test_database, value):

    with pytest.raises(ValueError):
        validate_timestamp(value)


def test_validate_null_timestamp(test_database):

    assert validate_timestamp(None) is None


# =========================================================
# EVENT PROCESSING TESTS
# =========================================================

def test_process_batch_accepts_event(test_database):

    batch = create_test_batch()

    result = process_batch(batch)

    assert result["total"] == 1
    assert result["accepted"] == 1
    assert result["duplicate"] == 0
    assert result["rejected"] == 0
    assert result["failed"] == 0

    with database.get_connection() as conn:

        event = conn.execute(
            """
            SELECT *
            FROM network_events
            WHERE event_id = ?
            """,
            ("test-event-001",)
        ).fetchone()

    assert event is not None
    assert event["source_type"] == "SAMPLE"
    assert event["sensor_id"] == "test-sensor-001"


def test_duplicate_event(test_database):

    batch = create_test_batch()

    first_result = process_batch(batch)
    second_result = process_batch(batch)

    assert first_result["accepted"] == 1
    assert second_result["duplicate"] == 1
    assert second_result["accepted"] == 0


def test_event_id_conflict_rejected(test_database):

    first_batch = create_test_batch()

    process_batch(first_batch)

    conflicting_event = create_test_event(
        event_id="test-event-001",
        src_ip="192.0.2.99"
    )

    second_batch = create_test_batch(
        batch_id="test-batch-002",
        events=[conflicting_event]
    )

    result = process_batch(second_batch)

    assert result["accepted"] == 0
    assert result["rejected"] == 1
    assert result["duplicate"] == 0


def test_invalid_event_is_rejected(test_database):

    batch = create_test_batch(
        batch_id="test-batch-003",
        events=[
            create_test_event(
                event_id="invalid-event-001",
                src_ip="999.999.999.999"
            ),
            create_test_event(
                event_id="valid-event-002"
            )
        ]
    )

    result = process_batch(batch)

    assert result["total"] == 2
    assert result["rejected"] == 1
    assert result["accepted"] == 1


# =========================================================
# BATCH CONSISTENCY TESTS
# =========================================================

def test_batch_conflict_different_sensor(test_database):

    first_batch = create_test_batch(
        batch_id="shared-batch",
        sensor_id="sensor-001"
    )

    process_batch(first_batch)

    second_batch = create_test_batch(
        batch_id="shared-batch",
        sensor_id="sensor-002",
        events=[
            create_test_event(
                event_id="another-event"
            )
        ]
    )

    with pytest.raises(BatchConflictError):
        process_batch(second_batch)

    with database.get_connection() as conn:

        count = conn.execute(
            """
            SELECT COUNT(*)
            FROM network_events
            WHERE batch_id = ?
            """,
            ("shared-batch",)
        ).fetchone()[0]

    assert count == 1


def test_batch_conflict_different_source(test_database):

    first_batch = create_test_batch(
        batch_id="shared-batch",
        source_type="SAMPLE"
    )

    process_batch(first_batch)

    second_batch = create_test_batch(
        batch_id="shared-batch",
        source_type="LIVE",
        events=[
            create_test_event(
                event_id="live-event-001"
            )
        ]
    )

    with pytest.raises(BatchConflictError):
        process_batch(second_batch)


def test_empty_batch_identity_rejected(test_database):

    batch = create_test_batch(
        batch_id="   "
    )

    with pytest.raises(ValueError):
        process_batch(batch)


# =========================================================
# SOURCE TYPE TESTS
# =========================================================

def test_sample_source_is_preserved(test_database):

    batch = create_test_batch(
        source_type="SAMPLE"
    )

    process_batch(batch)

    with database.get_connection() as conn:

        event = conn.execute(
            """
            SELECT source_type
            FROM network_events
            WHERE event_id = ?
            """,
            ("test-event-001",)
        ).fetchone()

    assert event["source_type"] == "SAMPLE"


def test_live_source_is_preserved(test_database):

    batch = create_test_batch(
        source_type="LIVE"
    )

    process_batch(batch)

    with database.get_connection() as conn:

        event = conn.execute(
            """
            SELECT source_type
            FROM network_events
            WHERE event_id = ?
            """,
            ("test-event-001",)
        ).fetchone()

    assert event["source_type"] == "LIVE"
