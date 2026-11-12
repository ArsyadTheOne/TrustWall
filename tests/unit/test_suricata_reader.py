
import json

import pytest

from backend.app.integrations.suricata.reader import (
    read_eve_batch
)


def test_read_valid_eve_events(tmp_path):

    eve_file = tmp_path / "eve.json"

    events = [
        {"event_type": "alert", "src_ip": "192.168.1.10"},
        {"event_type": "flow", "src_ip": "192.168.1.20"}
    ]

    eve_file.write_text(
        "".join(
            json.dumps(event) + "\n"
            for event in events
        ),
        encoding="utf-8"
    )

    result = read_eve_batch(eve_file)

    assert len(result["events"]) == 2
    assert result["invalid_lines"] == 0
    assert result["lines_read"] == 2
    assert result["events"][0]["event_type"] == "alert"


def test_read_respects_max_events(tmp_path):

    eve_file = tmp_path / "eve.json"

    first_line = '{"event_type":"alert"}\n'
    second_line = '{"event_type":"flow"}\n'

    eve_file.write_text(
        first_line + second_line,
        encoding="utf-8"
    )

    result = read_eve_batch(
        eve_file,
        max_events=1
    )

    assert len(result["events"]) == 1
    assert result["next_offset"] == len(
        first_line.encode("utf-8")
    )


def test_invalid_json_is_skipped(tmp_path):

    eve_file = tmp_path / "eve.json"

    eve_file.write_text(
        '{"event_type":"alert"}\n'
        '{"event_type":invalid}\n'
        '{"event_type":"flow"}\n',
        encoding="utf-8"
    )

    result = read_eve_batch(eve_file)

    assert len(result["events"]) == 2
    assert result["invalid_lines"] == 1


def test_non_object_json_is_skipped(tmp_path):

    eve_file = tmp_path / "eve.json"

    eve_file.write_text(
        '["alert"]\n'
        '{"event_type":"flow"}\n',
        encoding="utf-8"
    )

    result = read_eve_batch(eve_file)

    assert len(result["events"]) == 1
    assert result["invalid_lines"] == 1


def test_incomplete_last_line_is_deferred(tmp_path):

    eve_file = tmp_path / "eve.json"

    complete_line = '{"event_type":"alert"}\n'
    incomplete_line = '{"event_type":"flow"}'

    eve_file.write_bytes(
        (
            complete_line + incomplete_line
        ).encode("utf-8")
    )

    result = read_eve_batch(eve_file)

    assert len(result["events"]) == 1
    assert result["next_offset"] == len(
        complete_line.encode("utf-8")
    )


def test_incomplete_line_can_be_read_after_completion(tmp_path):

    eve_file = tmp_path / "eve.json"

    incomplete_line = '{"event_type":"alert"}'

    eve_file.write_text(
        incomplete_line,
        encoding="utf-8"
    )

    first_result = read_eve_batch(eve_file)

    assert len(first_result["events"]) == 0
    assert first_result["next_offset"] == 0

    with eve_file.open("a", encoding="utf-8") as file:
        file.write("\n")

    second_result = read_eve_batch(
        eve_file,
        offset=first_result["next_offset"]
    )

    assert len(second_result["events"]) == 1
    assert second_result["events"][0]["event_type"] == "alert"


@pytest.mark.parametrize(
    "offset",
    [-1, True, 1.5]
)
def test_invalid_offset_is_rejected(tmp_path, offset):

    eve_file = tmp_path / "eve.json"
    eve_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        read_eve_batch(
            eve_file,
            offset=offset
        )


@pytest.mark.parametrize(
    "max_events",
    [0, -1, True, 1.5]
)
def test_invalid_max_events_is_rejected(tmp_path, max_events):

    eve_file = tmp_path / "eve.json"
    eve_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError):
        read_eve_batch(
            eve_file,
            max_events=max_events
        )


def test_offset_beyond_file_size_is_rejected(tmp_path):

    eve_file = tmp_path / "eve.json"
    eve_file.write_text(
        '{"event_type":"alert"}\n',
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        read_eve_batch(
            eve_file,
            offset=10000
        )
