
import gzip
import hashlib
import json
import os
import re
import shutil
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






class PipelineError(Exception):
    """Error selama pemrosesan Suricata pipeline."""






def get_source_identity(file_path: Path) -> dict[str, Any]:

    stat = file_path.stat()

    return {
        "source_path": str(file_path.resolve()),
        "source_device": stat.st_dev,
        "source_inode": stat.st_ino
    }


def _prefix_sha256(file_path: str | Path, offset: int) -> str:
    """Fingerprint only acknowledged bytes so appends do not change file identity."""
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise PipelineError("Offset fingerprint checkpoint tidak valid")

    digest = hashlib.sha256()
    remaining = offset
    try:
        with Path(file_path).open("rb") as source:
            while remaining:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise PipelineError("File sumber lebih pendek dari offset checkpoint")
                digest.update(chunk)
                remaining -= len(chunk)
    except OSError as exc:
        raise PipelineError("Gagal memverifikasi isi sumber checkpoint") from exc
    return digest.hexdigest()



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






def save_checkpoint(
    checkpoint_path: Path,
    identity: dict[str, Any],
    offset: int,
    source_path: str | Path | None = None,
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
    if source_path is not None:
        data["prefix_sha256"] = _prefix_sha256(source_path, offset)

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






def _read_checkpoint_data(checkpoint_path: Path) -> dict[str, Any] | None:
    if not checkpoint_path.exists():
        return None
    try:
        with checkpoint_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise PipelineError("Checkpoint tidak dapat dibaca") from exc
    if not isinstance(data, dict) or data.get("version") != 1:
        raise PipelineError("Format atau versi checkpoint tidak valid")
    return data


def _rotation_cache_paths(
    checkpoint_path: Path,
    identity: dict[str, Any],
) -> tuple[Path, Path]:
    suffix = f"{identity['source_device']}-{identity['source_inode']}"
    cache = checkpoint_path.with_name(
        f"{checkpoint_path.name}.rotated-{suffix}.cache"
    )
    return cache, cache.with_name(cache.name + ".meta.json")


def _rotation_candidates(active_path: Path, compressed: bool) -> list[Path]:
    ending = r"\.gz" if compressed else ""
    pattern = re.compile(
        rf"^{re.escape(active_path.name)}\.(\d+){ending}$"
    )
    candidates = []
    try:
        for candidate in active_path.parent.iterdir():
            match = pattern.fullmatch(candidate.name)
            if match and candidate.is_file():
                candidates.append((int(match.group(1)), candidate))
    except OSError as exc:
        raise PipelineError("Gagal memeriksa file rotasi Suricata") from exc
    return [path for _number, path in sorted(candidates, key=lambda item: item[0])]


def _materialize_compressed_rotation(
    archive_path: Path,
    checkpoint_path: Path,
    identity: dict[str, Any],
) -> Path:
    cache_path, metadata_path = _rotation_cache_paths(
        checkpoint_path,
        identity,
    )
    archive_stat = archive_path.stat()
    metadata = {
        "checkpoint_identity": identity,
        "archive_path": str(archive_path.resolve()),
        "archive_device": archive_stat.st_dev,
        "archive_inode": archive_stat.st_ino,
        "archive_size": archive_stat.st_size,
        "archive_mtime_ns": archive_stat.st_mtime_ns,
    }

    if cache_path.is_file() and metadata_path.is_file():
        try:
            cached_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if cached_metadata == metadata:
                return cache_path
        except (OSError, json.JSONDecodeError):
            pass

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    metadata_temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=cache_path.parent,
            prefix=cache_path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as output:
            temporary_path = Path(output.name)
            with gzip.open(archive_path, "rb") as source:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            output.flush()
            os.fsync(output.fileno())

        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, cache_path)

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=metadata_path.parent,
            prefix=metadata_path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as metadata_file:
            metadata_temporary_path = Path(metadata_file.name)
            json.dump(metadata, metadata_file, ensure_ascii=False, sort_keys=True)
            metadata_file.write("\n")
            metadata_file.flush()
            os.fsync(metadata_file.fileno())

        os.chmod(metadata_temporary_path, 0o600)
        os.replace(metadata_temporary_path, metadata_path)
        return cache_path
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        if metadata_temporary_path is not None:
            metadata_temporary_path.unlink(missing_ok=True)
        raise PipelineError("Gagal memulihkan arsip rotasi EVE terkompresi") from exc


def resolve_checkpoint_source(
    active_path: Path,
    checkpoint_path: Path,
) -> tuple[Path, dict[str, Any], bool, Path | None]:
    """Resolve the exact EVE file referenced by the checkpoint after log rotation.

    Compressed recovery is accepted only when a single archive is unambiguous.
    A materialized cache lets the collector resume without repeatedly inflating
    a large gzip file. If the original source cannot be identified safely, the
    pipeline fails closed instead of silently skipping events.
    """
    active_identity = get_source_identity(active_path)
    data = _read_checkpoint_data(checkpoint_path)
    if data is None:
        return active_path, active_identity, False, None

    if data.get("source_path") != active_identity["source_path"]:
        raise PipelineError("Checkpoint berasal dari path EVE yang berbeda")

    source_device = data.get("source_device")
    source_inode = data.get("source_inode")
    if (
        isinstance(source_device, bool)
        or not isinstance(source_device, int)
        or isinstance(source_inode, bool)
        or not isinstance(source_inode, int)
    ):
        raise PipelineError("Identitas file pada checkpoint tidak valid")

    checkpoint_identity = {
        "source_path": active_identity["source_path"],
        "source_device": source_device,
        "source_inode": source_inode,
    }
    checkpoint_offset = data.get("offset")
    if (
        isinstance(checkpoint_offset, bool)
        or not isinstance(checkpoint_offset, int)
        or checkpoint_offset < 0
    ):
        raise PipelineError("Nilai offset checkpoint tidak valid")
    prefix_digest = data.get("prefix_sha256")
    if prefix_digest is not None and (
        not isinstance(prefix_digest, str)
        or not re.fullmatch(r"[a-f0-9]{64}", prefix_digest)
    ):
        raise PipelineError("Fingerprint checkpoint tidak valid")

    def prefix_matches(path: Path) -> bool:
        if prefix_digest is None:
            return True
        try:
            return _prefix_sha256(path, checkpoint_offset) == prefix_digest
        except PipelineError:
            return False

    if (
        active_identity["source_device"] == source_device
        and active_identity["source_inode"] == source_inode
        and prefix_matches(active_path)
    ):
        return active_path, active_identity, False, None

    cache_path, metadata_path = _rotation_cache_paths(
        checkpoint_path,
        checkpoint_identity,
    )
    if cache_path.is_file() and metadata_path.is_file():
        try:
            cached_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if (
                cached_metadata.get("checkpoint_identity") == checkpoint_identity
                and prefix_matches(cache_path)
            ):
                return cache_path, checkpoint_identity, True, cache_path
        except (OSError, json.JSONDecodeError):
            pass
        cache_path.unlink(missing_ok=True)
        metadata_path.unlink(missing_ok=True)

    for candidate in _rotation_candidates(active_path, compressed=False):
        try:
            candidate_stat = candidate.stat()
        except OSError:
            continue
        if (
            candidate_stat.st_dev == source_device
            and candidate_stat.st_ino == source_inode
            and prefix_matches(candidate)
        ):
            return candidate, checkpoint_identity, True, None

    compressed_candidates = _rotation_candidates(active_path, compressed=True)
    if len(compressed_candidates) == 1:
        cache_path = _materialize_compressed_rotation(
            compressed_candidates[0],
            checkpoint_path,
            checkpoint_identity,
        )
        if not prefix_matches(cache_path):
            cache_path.unlink(missing_ok=True)
            cache_path.with_name(cache_path.name + ".meta.json").unlink(missing_ok=True)
            raise PipelineError(
                "Arsip gzip tidak cocok dengan isi yang sudah diproses. "
                "Checkpoint dipertahankan untuk mencegah kehilangan event."
            )
        return cache_path, checkpoint_identity, True, cache_path

    if len(compressed_candidates) > 1:
        raise PipelineError(
            "Checkpoint menunjuk file EVE lama, tetapi beberapa arsip gzip "
            "membuat sumber rotasi tidak dapat diidentifikasi dengan aman. "
            "Checkpoint dipertahankan; tidak ada event yang dilewati."
        )

    raise PipelineError(
        "Identitas file EVE berubah dan arsip sumber tidak ditemukan. "
        "Checkpoint dipertahankan untuk mencegah kehilangan event."
    )


def _complete_rotated_source(
    active_path: Path,
    checkpoint_path: Path,
    source_path: Path,
    identity: dict[str, Any],
    is_rotated: bool,
    cache_path: Path | None,
    source_size: int,
    next_offset: int,
) -> bool:
    if not is_rotated or next_offset != source_size:
        return False

    active_identity = get_source_identity(active_path)
    save_checkpoint(checkpoint_path, active_identity, 0, source_path=active_path)

    if cache_path is not None:
        cache_path.unlink(missing_ok=True)
        cache_path.with_name(cache_path.name + ".meta.json").unlink(missing_ok=True)

    return True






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






def process_eve_file_once(
    file_path: str | Path,
    checkpoint_path: str | Path,
    sensor_id: str,
    api_url: str,
    token: str,
    max_events: int = 100,
    timeout: float = 10.0
) -> dict[str, Any]:

    active_path = Path(file_path).expanduser().resolve()
    checkpoint = Path(checkpoint_path).expanduser().resolve()

    if not active_path.is_file():
        raise FileNotFoundError(
            f"File Suricata tidak ditemukan: {active_path}"
        )

    if not isinstance(sensor_id, str) or not sensor_id.strip():
        raise ValueError("sensor_id wajib diisi")

    source_path, identity, is_rotated, cache_path = resolve_checkpoint_source(
        active_path,
        checkpoint,
    )
    initial_stat = source_path.stat()

    offset = load_checkpoint(
        checkpoint,
        identity,
        initial_stat.st_size,
    )



    read_result = read_eve_batch(
        file_path=source_path,
        offset=offset,
        max_events=max_events,
        allow_unterminated_final_line=is_rotated,
    )

    events = read_result["events"]
    next_offset = read_result["next_offset"]
    invalid_records = read_result["invalid_records"]
    invalid_lines = len(invalid_records)


    current_stat = source_path.stat()
    if (
        current_stat.st_dev != initial_stat.st_dev
        or current_stat.st_ino != initial_stat.st_ino
    ):
        raise PipelineError("File EVE berubah selama proses pembacaan")

    if current_stat.st_size < next_offset:
        raise PipelineError("File EVE terpotong selama proses pembacaan")

    if not is_rotated and get_source_identity(active_path) != identity:
        raise PipelineError("File EVE berubah selama proses pembacaan")

    source_size = current_stat.st_size


    if not events:
        if invalid_records:
            quarantined_lines = write_dead_letter_records(
                checkpoint.with_name(checkpoint.name + ".dead-letter.jsonl"),
                identity,
                invalid_records,
            )
            completed = _complete_rotated_source(
                active_path, checkpoint, source_path, identity,
                is_rotated, cache_path, source_size, next_offset,
            )
            if not completed:
                save_checkpoint(checkpoint, identity, next_offset, source_path=source_path)
            return {
                "success": True,
                "status": "rotated_source_completed" if completed else "quarantined_only",
                "events_read": 0,
                "start_offset": offset,
                "next_offset": next_offset,
                "invalid_lines": invalid_lines,
                "quarantined_lines": quarantined_lines,
            }

        completed = _complete_rotated_source(
            active_path, checkpoint, source_path, identity,
            is_rotated, cache_path, source_size, next_offset,
        )
        if completed:
            status = "rotated_source_completed"
        elif next_offset > offset:
            save_checkpoint(checkpoint, identity, next_offset, source_path=source_path)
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
            "quarantined_lines": 0,
        }


    batch_id = generate_batch_id(sensor_id, events)
    batch = build_event_batch(
        eve_events=events,
        sensor_id=sensor_id,
        batch_id=batch_id,
    )

    sender_result = send_event_batch(
        batch=batch,
        api_url=api_url,
        token=token,
        timeout=timeout,
    )
    api_result = validate_api_result(sender_result, expected_total=len(events))

    quarantined_lines = write_dead_letter_records(
        checkpoint.with_name(checkpoint.name + ".dead-letter.jsonl"),
        identity,
        invalid_records,
    )


    save_checkpoint(checkpoint, identity, next_offset, source_path=source_path)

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
        **api_result,
    }
