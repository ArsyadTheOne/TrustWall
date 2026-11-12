
import json

import pytest

from backend.app.integrations.suricata import pipeline

from backend.app.integrations.suricata.sender import (
    EventSendError
)


# =========================================================
# TEST CONFIGURATION
# =========================================================

SENSOR_ID = "sensor-pipeline-test-001"

API_URL = "http://127.0.0.1:8000/api/v1/events/batch"

TOKEN = "pipeline-test-token"


def sample_event():

    return {
        "timestamp": "2026-11-11T10:00:00Z",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": 51514,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP"
    }


def create_eve_file(tmp_path, content):

    file_path = tmp_path / "eve.json"

    file_path.write_text(
        content,
        encoding="utf-8"
    )

    return file_path


def successful_response(batch):

    total = len(batch["events"])

    return {
        "success": True,
        "status_code": 200,
        "response": {
            "success": True,
            "total": total,
            "accepted": total,
            "duplicate": 0,
            "rejected": 0,
            "failed": 0,
            "events": []
        }
    }


# =========================================================
# TEST 1: SUCCESSFUL PIPELINE
# =========================================================

def test_pipeline_success_sends_and_saves_checkpoint(
    tmp_path,
    monkeypatch
):

    event = sample_event()

    file_path = create_eve_file(
        tmp_path,
        json.dumps(event) + "\n"
    )

    checkpoint = tmp_path / "checkpoint.json"

    captured = {}

    def mock_sender(batch, api_url, token, timeout):

        captured["batch"] = batch

        return successful_response(batch)

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        mock_sender
    )

    result = pipeline.process_eve_file_once(
        file_path,
        checkpoint,
        SENSOR_ID,
        API_URL,
        TOKEN
    )

    assert result["success"] is True
    assert result["status"] == "sent"
    assert result["accepted"] == 1
    assert result["duplicate"] == 0

    assert captured["batch"]["source_type"] == "LIVE"

    assert checkpoint.exists()

    checkpoint_data = json.loads(
        checkpoint.read_text(encoding="utf-8")
    )

    assert checkpoint_data["offset"] == file_path.stat().st_size


# =========================================================
# TEST 2: INCOMPLETE JSON LINE
# =========================================================

def test_pipeline_waits_for_incomplete_line(
    tmp_path,
    monkeypatch
):

    event = sample_event()

    file_path = create_eve_file(
        tmp_path,
        json.dumps(event)
    )

    checkpoint = tmp_path / "checkpoint.json"

    def mock_sender(*args, **kwargs):

        pytest.fail(
            "Sender tidak boleh dipanggil untuk baris belum lengkap"
        )

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        mock_sender
    )

    result = pipeline.process_eve_file_once(
        file_path,
        checkpoint,
        SENSOR_ID,
        API_URL,
        TOKEN
    )

    assert result["status"] == "waiting"
    assert result["events_read"] == 0

    assert not checkpoint.exists()


# =========================================================
# TEST 3: INVALID JSON LINE
def test_pipeline_quarantines_invalid_json_and_saves_checkpoint(
    tmp_path,
    monkeypatch
):

    file_path = create_eve_file(
        tmp_path,
        '{"invalid-json": }\n'
    )

    checkpoint = tmp_path / "checkpoint.json"

    result = pipeline.process_eve_file_once(
        file_path,
        checkpoint,
        SENSOR_ID,
        API_URL,
        TOKEN
    )

    assert result["success"] is True
    assert result["status"] == "quarantined_only"
    assert result["events_read"] == 0
    assert result["invalid_lines"] == 1
    assert result["quarantined_lines"] == 1

    assert checkpoint.exists()

    checkpoint_data = json.loads(
        checkpoint.read_text(encoding="utf-8")
    )

    assert checkpoint_data["offset"] == file_path.stat().st_size

    dead_letter = checkpoint.with_name(
        checkpoint.name + ".dead-letter.jsonl"
    )

    assert dead_letter.exists()

    records = dead_letter.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(records) == 1

    record = json.loads(records[0])

    assert record["raw_line"] == '{"invalid-json": }'
    assert record["byte_offset"] == 0# =========================================================



# =========================================================
# TEST 4: API REJECTED EVENT
# =========================================================

def test_pipeline_does_not_advance_on_rejected_event(
    tmp_path,
    monkeypatch
):

    event = sample_event()

    file_path = create_eve_file(
        tmp_path,
        json.dumps(event) + "\n"
    )

    checkpoint = tmp_path / "checkpoint.json"

    def mock_sender(batch, api_url, token, timeout):

        return {
            "success": True,
            "status_code": 200,
            "response": {
                "success": True,
                "total": 1,
                "accepted": 0,
                "duplicate": 0,
                "rejected": 1,
                "failed": 0
            }
        }

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        mock_sender
    )

    with pytest.raises(pipeline.PipelineError):

        pipeline.process_eve_file_once(
            file_path,
            checkpoint,
            SENSOR_ID,
            API_URL,
            TOKEN
        )

    assert not checkpoint.exists()


# =========================================================
# TEST 5: RETRY PRESERVES BATCH ID
# =========================================================

def test_pipeline_retry_reuses_same_batch_id(
    tmp_path,
    monkeypatch
):

    event = sample_event()

    file_path = create_eve_file(
        tmp_path,
        json.dumps(event) + "\n"
    )

    checkpoint = tmp_path / "checkpoint.json"

    batch_ids = []

    def mock_sender(batch, api_url, token, timeout):

        batch_ids.append(batch["batch_id"])

        if len(batch_ids) == 1:

            raise EventSendError(
                "Simulated connection failure"
            )

        return successful_response(batch)

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        mock_sender
    )

    with pytest.raises(EventSendError):

        pipeline.process_eve_file_once(
            file_path,
            checkpoint,
            SENSOR_ID,
            API_URL,
            TOKEN
        )

    assert not checkpoint.exists()

    result = pipeline.process_eve_file_once(
        file_path,
        checkpoint,
        SENSOR_ID,
        API_URL,
        TOKEN
    )

    assert result["success"] is True

    assert len(batch_ids) == 2

    assert batch_ids[0] == batch_ids[1]

    assert checkpoint.exists()


# =========================================================
# TEST 6: EMPTY LINES
# =========================================================

def test_pipeline_advances_over_blank_lines(
    tmp_path,
    monkeypatch
):

    file_path = create_eve_file(
        tmp_path,
        "\n\n"
    )

    checkpoint = tmp_path / "checkpoint.json"

    def mock_sender(*args, **kwargs):

        pytest.fail(
            "Sender tidak boleh dipanggil untuk baris kosong"
        )

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        mock_sender
    )

    result = pipeline.process_eve_file_once(
        file_path,
        checkpoint,
        SENSOR_ID,
        API_URL,
        TOKEN
    )

    assert result["status"] == "advanced_empty_lines"

    assert result["events_read"] == 0

    assert checkpoint.exists()


# =========================================================
# TEST 7: CHECKPOINT FILE IDENTITY
# =========================================================

def test_pipeline_rejects_changed_checkpoint_identity(
    tmp_path,
    monkeypatch
):

    event = sample_event()

    file_path = create_eve_file(
        tmp_path,
        json.dumps(event) + "\n"
    )

    checkpoint = tmp_path / "checkpoint.json"

    def mock_sender(batch, api_url, token, timeout):

        return successful_response(batch)

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        mock_sender
    )

    pipeline.process_eve_file_once(
        file_path,
        checkpoint,
        SENSOR_ID,
        API_URL,
        TOKEN
    )

    data = json.loads(
        checkpoint.read_text(encoding="utf-8")
    )

    data["source_inode"] += 1

    checkpoint.write_text(
        json.dumps(data),
        encoding="utf-8"
    )

    with pytest.raises(pipeline.PipelineError):

        pipeline.process_eve_file_once(
            file_path,
            checkpoint,
            SENSOR_ID,
            API_URL,
            TOKEN
        )
