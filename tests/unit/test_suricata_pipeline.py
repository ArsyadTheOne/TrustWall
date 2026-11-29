
import gzip
import json
from pathlib import Path

import pytest

from backend.app.integrations.suricata import pipeline

from backend.app.integrations.suricata.sender import (
    EventSendError
)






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


def force_reused_active_inode(monkeypatch, active_path, checkpoint_data):
    original_get_source_identity = pipeline.get_source_identity
    old_device = checkpoint_data["source_device"]
    old_inode = checkpoint_data["source_inode"]

    def reused_inode_identity(path):
        identity = original_get_source_identity(path)
        if Path(path).resolve() == active_path.resolve():
            identity["source_device"] = old_device
            identity["source_inode"] = old_inode
        return identity

    monkeypatch.setattr(pipeline, "get_source_identity", reused_inode_identity)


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
    assert record["byte_offset"] == 0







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






def test_pipeline_recovers_uncompressed_rotated_file_before_new_file(
    tmp_path,
    monkeypatch,
):
    first_event = sample_event()
    second_event = {**sample_event(), "src_port": 51515}
    third_event = {**sample_event(), "src_port": 51516}
    file_path = create_eve_file(tmp_path, json.dumps(first_event) + "\n")
    checkpoint = tmp_path / "checkpoint.json"
    sent_events = []

    def mock_sender(batch, api_url, token, timeout):
        sent_events.extend(item["raw_event"]["src_port"] for item in batch["events"])
        return successful_response(batch)

    monkeypatch.setattr(pipeline, "send_event_batch", mock_sender)
    pipeline.process_eve_file_once(file_path, checkpoint, SENSOR_ID, API_URL, TOKEN)

    with file_path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(second_event) + "\n")
    rotated_path = tmp_path / "eve.json.1"
    file_path.rename(rotated_path)
    file_path.write_text(json.dumps(third_event) + "\n", encoding="utf-8")

    recovered = pipeline.process_eve_file_once(
        file_path, checkpoint, SENSOR_ID, API_URL, TOKEN
    )
    assert recovered["status"] == "sent"
    assert sent_events == [first_event["src_port"], second_event["src_port"]]

    completed = pipeline.process_eve_file_once(
        file_path, checkpoint, SENSOR_ID, API_URL, TOKEN
    )
    assert completed["status"] == "rotated_source_completed"

    checkpoint_data = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert checkpoint_data["source_inode"] == file_path.stat().st_ino
    assert checkpoint_data["offset"] == 0

    latest = pipeline.process_eve_file_once(
        file_path, checkpoint, SENSOR_ID, API_URL, TOKEN
    )
    assert latest["status"] == "sent"
    assert sent_events == [
        first_event["src_port"],
        second_event["src_port"],
        third_event["src_port"],
    ]






def test_pipeline_recovers_single_compressed_rotation_and_cleans_cache(
    tmp_path,
    monkeypatch,
):
    first_event = sample_event()
    second_event = {**sample_event(), "src_port": 52525}
    third_event = {**sample_event(), "src_port": 53535}
    file_path = create_eve_file(tmp_path, json.dumps(first_event) + "\n")
    checkpoint = tmp_path / "checkpoint.json"
    sent_events = []

    def mock_sender(batch, api_url, token, timeout):
        sent_events.extend(item["raw_event"]["src_port"] for item in batch["events"])
        return successful_response(batch)

    monkeypatch.setattr(pipeline, "send_event_batch", mock_sender)
    pipeline.process_eve_file_once(file_path, checkpoint, SENSOR_ID, API_URL, TOKEN)
    original_checkpoint = json.loads(checkpoint.read_text(encoding="utf-8"))



    with file_path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(second_event))
    archive_path = tmp_path / "eve.json.1.gz"
    with gzip.open(archive_path, "wb") as archive:
        archive.write(file_path.read_bytes())
    file_path.unlink()
    file_path.write_text(json.dumps(third_event) + "\n", encoding="utf-8")
    force_reused_active_inode(monkeypatch, file_path, original_checkpoint)

    recovered = pipeline.process_eve_file_once(
        file_path, checkpoint, SENSOR_ID, API_URL, TOKEN
    )
    assert recovered["status"] == "sent"
    assert sent_events == [first_event["src_port"], second_event["src_port"]]

    checkpoint_data = json.loads(checkpoint.read_text(encoding="utf-8"))
    cache_path, metadata_path = pipeline._rotation_cache_paths(
        checkpoint,
        {
            "source_device": checkpoint_data["source_device"],
            "source_inode": checkpoint_data["source_inode"],
        },
    )
    assert cache_path.exists()
    assert metadata_path.exists()

    completed = pipeline.process_eve_file_once(
        file_path, checkpoint, SENSOR_ID, API_URL, TOKEN
    )
    assert completed["status"] == "rotated_source_completed"
    assert not cache_path.exists()
    assert not metadata_path.exists()

    latest = pipeline.process_eve_file_once(
        file_path, checkpoint, SENSOR_ID, API_URL, TOKEN
    )
    assert latest["status"] == "sent"
    assert sent_events == [
        first_event["src_port"],
        second_event["src_port"],
        third_event["src_port"],
    ]






def test_pipeline_detects_reused_inode_when_checkpoint_prefix_changes(
    tmp_path,
    monkeypatch,
):
    original_event = sample_event()
    file_path = create_eve_file(tmp_path, json.dumps(original_event) + "\n")
    checkpoint = tmp_path / "checkpoint.json"
    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        lambda batch, api_url, token, timeout: successful_response(batch),
    )
    pipeline.process_eve_file_once(file_path, checkpoint, SENSOR_ID, API_URL, TOKEN)
    checkpoint_before = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert checkpoint_before["prefix_sha256"]

    file_path.unlink()
    replacement_event = {**original_event, "src_port": original_event["src_port"] + 1}
    file_path.write_text(json.dumps(replacement_event) + "\n", encoding="utf-8")
    force_reused_active_inode(monkeypatch, file_path, checkpoint_before)
    with pytest.raises(pipeline.PipelineError, match="arsip sumber tidak ditemukan"):
        pipeline.process_eve_file_once(file_path, checkpoint, SENSOR_ID, API_URL, TOKEN)

    assert json.loads(checkpoint.read_text(encoding="utf-8")) == checkpoint_before


def test_pipeline_fails_closed_when_compressed_rotation_is_ambiguous(
    tmp_path,
    monkeypatch,
):
    event = sample_event()
    file_path = create_eve_file(tmp_path, json.dumps(event) + "\n")
    checkpoint = tmp_path / "checkpoint.json"

    monkeypatch.setattr(
        pipeline,
        "send_event_batch",
        lambda batch, api_url, token, timeout: successful_response(batch),
    )
    pipeline.process_eve_file_once(file_path, checkpoint, SENSOR_ID, API_URL, TOKEN)
    original_checkpoint = json.loads(checkpoint.read_text(encoding="utf-8"))

    archive_bytes = gzip.compress(file_path.read_bytes())
    (tmp_path / "eve.json.1.gz").write_bytes(archive_bytes)
    (tmp_path / "eve.json.2.gz").write_bytes(archive_bytes)
    file_path.unlink()
    file_path.write_text(json.dumps({**event, "src_port": 54545}) + "\n", encoding="utf-8")
    force_reused_active_inode(monkeypatch, file_path, original_checkpoint)

    with pytest.raises(pipeline.PipelineError, match="beberapa arsip gzip"):
        pipeline.process_eve_file_once(file_path, checkpoint, SENSOR_ID, API_URL, TOKEN)

    assert json.loads(checkpoint.read_text(encoding="utf-8")) == original_checkpoint
