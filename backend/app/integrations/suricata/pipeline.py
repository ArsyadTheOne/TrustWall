
import hashlib
import json
import os
import tempfile

from pathlib import Path
from typing import Any

from backend.app.integrations.suricata.reader import (
    read_eve_batch
)

from backend.app.integrations.suricata.adapter import (
    build_event_batch,
    generate_event_id
)

from backend.app.integrations.suricata.sender import (
    send_event_batch
)


# =========================================================
# PIPELINE ERROR
# =========================================================

class PipelineError(Exception):
    """Error selama pemrosesan Suricata pipeline."""


# =========================================================
# CHECKPOINT IDENTITY
# =========================================================

def get_source_identity(file_path: Path) -> dict[str, Any]:

    stat = file_path.stat()

    return {
        "source_path": str(file_path.resolve()),
        "source_device": stat.st_dev,
        "source_inode": stat.st_ino
    }


# =========================================================
# CHECKPOINT LOADER
# =========================================================

def load_checkpoint(
    checkpoint_path: Path,
    identity: dict[str, Any],
    file_size: int
) -> int:

    if not checkpoint_path.exists():
        return 0

    try:
        with checkpoint_path.open(
            "r",
            encoding="utf-8"
        ) as file:
            data = json.load(file)

    except (OSError, json.JSONDecodeError) as exc:
        raise PipelineError(
            "Checkpoint tidak dapat dibaca"
        ) from exc

    if not isinstance(data, dict):
        raise PipelineError("Format checkpoint tidak valid")

    if data.get("version") != 1:
        raise PipelineError("Versi checkpoint tidak didukung")

    for key, value in identity.items():

        if data.get(key) != value:
            raise PipelineError(
                "Identitas file EVE berubah. "
                "Gunakan checkpoint baru untuk file baru."
            )

    offset = data.get("offset")

    if (
        isinstance(offset, bool)
        or not isinstance(offset, int)
        or offset < 0
    ):
        raise PipelineError(
            "Nilai offset checkpoint tidak valid"
        )

    if offset > file_size:
        raise PipelineError(
            "Offset checkpoint melebihi ukuran file"
        )

    return offset


# =========================================================
# ATOMIC CHECKPOINT SAVER
# =========================================================

def save_checkpoint(
    checkpoint_path: Path,
    identity: dict[str, Any],
    offset: int
) -> None:

    checkpoint_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    data = {
        "version": 1,
        **identity,
        "offset": offset
    }

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=checkpoint_path.parent,
            prefix=checkpoint_path.name + ".",
            suffix=".tmp",
            delete=False
        ) as file:

            temp_path = Path(file.name)

            json.dump(
                data,
                file,
                ensure_ascii=False,
                indent=2
            )

            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        os.replace(
            temp_path,
            checkpoint_path
        )

    except OSError as exc:

        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

        raise PipelineError(
            "Gagal menyimpan checkpoint"
        ) from exc


# =========================================================
# DETERMINISTIC BATCH ID
# =========================================================

def generate_batch_id(
    sensor_id: str,
    events: list[dict[str, Any]]
) -> str:

    if not events:
        raise ValueError(
            "Batch harus memiliki minimal satu event"
        )

    event_ids = [
        generate_event_id(sensor_id, event)
        for event in events
    ]

    identity = (
        sensor_id.strip()
        + "\n"
        + "\n".join(event_ids)
    )

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    return f"suricata-{digest}"


# =========================================================
# API RESPONSE VALIDATION
# =========================================================

def validate_api_result(
    sender_result: dict[str, Any],
    expected_total: int
) -> dict[str, Any]:

    if not isinstance(sender_result, dict):
        raise PipelineError(
            "Format hasil pengiriman tidak valid"
        )

    if sender_result.get("success") is not True:
        raise PipelineError(
            "Pengiriman event tidak berhasil"
        )

    api_result = sender_result.get("response")

    if not isinstance(api_result, dict):
        raise PipelineError(
            "Respons API tidak valid"
        )

    if api_result.get("success") is not True:
        raise PipelineError(
            "Trustwall API melaporkan kegagalan"
        )

    def get_count(name: str) -> int:

        value = api_result.get(name)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise PipelineError(
                f"Jumlah {name} dari API tidak valid"
            )

        return value

    total = get_count("total")
    accepted = get_count("accepted")
    duplicate = get_count("duplicate")
    rejected = get_count("rejected")
    failed = get_count("failed")

    if total != expected_total:
        raise PipelineError(
            "Jumlah event API tidak sesuai dengan batch"
        )

    if rejected > 0 or failed > 0:
        raise PipelineError(
            "Ada event yang ditolak atau gagal. "
            "Checkpoint tidak akan dimajukan."
        )

    if accepted + duplicate != total:
        raise PipelineError(
            "Tidak semua event berhasil diproses"
        )

    return {
        "total": total,
        "accepted": accepted,
        "duplicate": duplicate,
        "rejected": rejected,
        "failed": failed
    }



# =========================================================
# DEAD LETTER / INVALID EVE RECORDS
# =========================================================

def write_dead_letter_records(
    dead_letter_path: Path,
    identity: dict[str, Any],
    records: list[dict[str, Any]]
) -> int:

    if not records:
        return 0

    dead_letter_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    existing_ids = set()

    if dead_letter_path.exists():

        try:
            with dead_letter_path.open(
                "r",
                encoding="utf-8"
            ) as file:

                for line in file:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    if isinstance(item, dict):
                        record_id = item.get("record_id")
                        if isinstance(record_id, str):
                            existing_ids.add(record_id)

        except OSError as exc:
            raise PipelineError(
                "Gagal membaca file karantina"
            ) from exc

    new_records = []

    for record in records:

        raw_line = record["raw_line"]
        byte_offset = record["offset"]

        material = (
            str(identity["source_path"])
            + "\n"
            + str(identity["source_device"])
            + "\n"
            + str(identity["source_inode"])
            + "\n"
            + str(byte_offset)
            + "\n"
            + raw_line
        )

        record_id = hashlib.sha256(
            material.encode("utf-8")
        ).hexdigest()

        if record_id in existing_ids:
            continue

        new_records.append({
            "record_id": record_id,
            **identity,
            "byte_offset": byte_offset,
            "next_offset": record["next_offset"],
            "error": record["error"],
            "raw_line": raw_line
        })

        existing_ids.add(record_id)

    if not new_records:
        return 0

    try:

        with dead_letter_path.open(
            "a",
            encoding="utf-8"
        ) as file:

            for item in new_records:
                file.write(
                    json.dumps(
                        item,
                        ensure_ascii=False,
                        sort_keys=True
                    ) + "\n"
                )

            file.flush()
            os.fsync(file.fileno())

    except OSError as exc:
        raise PipelineError(
            "Gagal menyimpan event ke file karantina"
        ) from exc

    return len(new_records)


# =========================================================
# MAIN SURICATA PIPELINE
# =========================================================

def process_eve_file_once(
    file_path: str | Path,
    checkpoint_path: str | Path,
    sensor_id: str,
    api_url: str,
    token: str,
    max_events: int = 100,
    timeout: float = 10.0
) -> dict[str, Any]:

    source_path = Path(file_path).expanduser().resolve()

    checkpoint = Path(
        checkpoint_path
    ).expanduser().resolve()

    if not source_path.is_file():
        raise FileNotFoundError(
            f"File Suricata tidak ditemukan: {source_path}"
        )

    if not isinstance(sensor_id, str) or not sensor_id.strip():
        raise ValueError("sensor_id wajib diisi")

    identity = get_source_identity(source_path)

    initial_stat = source_path.stat()

    offset = load_checkpoint(
        checkpoint,
        identity,
        initial_stat.st_size
    )

    # 1. Membaca EVE JSON

    read_result = read_eve_batch(
        file_path=source_path,
        offset=offset,
        max_events=max_events
    )

    events = read_result["events"]

    next_offset = read_result["next_offset"]

    invalid_records = read_result["invalid_records"]
    invalid_lines = len(invalid_records)

    # 2. Memastikan file tidak berganti saat dibaca

    current_identity = get_source_identity(source_path)

    if current_identity != identity:
        raise PipelineError(
            "File EVE berubah selama proses pembacaan"
        )

    if source_path.stat().st_size < next_offset:
        raise PipelineError(
            "File EVE terpotong selama proses pembacaan"
        )

    # 3. Baris JSON rusak akan dikarantina
    # sebelum checkpoint dimajukan.

    # 4. Menangani kondisi tidak ada event valid

    if not events:

        if invalid_records:

            quarantined_lines = write_dead_letter_records(
                checkpoint.with_name(
                    checkpoint.name + ".dead-letter.jsonl"
                ),
                identity,
                invalid_records
            )

            save_checkpoint(
                checkpoint,
                identity,
                next_offset
            )

            return {
                "success": True,
                "status": "quarantined_only",
                "events_read": 0,
                "start_offset": offset,
                "next_offset": next_offset,
                "invalid_lines": invalid_lines,
                "quarantined_lines": quarantined_lines
            }

        if next_offset > offset:

            save_checkpoint(
                checkpoint,
                identity,
                next_offset
            )

            status = "advanced_empty_lines"

        else:
            status = "waiting"

        return {
            "success": True,
            "status": status,
            "events_read": 0,
            "start_offset": offset,
            "next_offset": next_offset,
            "invalid_lines": 0,
            "quarantined_lines": 0
        }

    # 5. Membuat batch dengan ID deterministik

    batch_id = generate_batch_id(
        sensor_id,
        events
    )

    batch = build_event_batch(
        eve_events=events,
        sensor_id=sensor_id,
        batch_id=batch_id
    )

    # 6. Mengirim batch ke Trustwall API

    sender_result = send_event_batch(
        batch=batch,
        api_url=api_url,
        token=token,
        timeout=timeout
    )

    # 7. Memastikan seluruh event berhasil diproses

    api_result = validate_api_result(
        sender_result,
        expected_total=len(events)
    )

    # 8. Simpan baris rusak setelah event valid berhasil diproses

    quarantined_lines = write_dead_letter_records(
        checkpoint.with_name(
            checkpoint.name + ".dead-letter.jsonl"
        ),
        identity,
        invalid_records
    )

    # 9. Memajukan checkpoint setelah seluruh proses berhasil

    save_checkpoint(
        checkpoint,
        identity,
        next_offset
    )

    return {
        "success": True,
        "status": "sent",
        "batch_id": batch_id,
        "sensor_id": sensor_id,
        "source_type": "LIVE",
        "events_read": len(events),
        "start_offset": offset,
        "next_offset": next_offset,
        "invalid_lines": invalid_lines,
        "quarantined_lines": quarantined_lines,
        "api_status_code": sender_result["status_code"],
        **api_result
    }
