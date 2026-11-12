
import ipaddress
import json
import sqlite3

from datetime import datetime, timezone

from backend.app.db.database import get_connection


# =========================================================
# CUSTOM EXCEPTION
# =========================================================

class BatchConflictError(Exception):
    """Terjadi ketika identitas batch digunakan secara tidak konsisten."""


# =========================================================
# TIME UTILITIES
# =========================================================

def utc_now():
    return (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def validate_timestamp(value):
    if value is None:
        return None

    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp harus berupa teks yang valid")

    try:
        normalized = (
            value[:-1] + "+00:00"
            if value.endswith("Z")
            else value
        )

        parsed = datetime.fromisoformat(normalized)

        if parsed.utcoffset() is None:
            raise ValueError("Timestamp harus memiliki zona waktu")

        return value

    except ValueError:
        raise ValueError("Format timestamp ISO 8601 tidak valid")


# =========================================================
# IP VALIDATION
# =========================================================

def normalize_ip(value):
    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError("Alamat IP harus berupa teks")

    try:
        return str(ipaddress.ip_address(value))

    except ValueError:
        raise ValueError("Format alamat IP tidak valid")


# =========================================================
# PORT VALIDATION
# =========================================================

def normalize_port(value):
    if value is None:
        return None

    # Boolean tidak boleh dianggap sebagai nomor port
    if isinstance(value, bool):
        raise ValueError(
            "Nomor port harus berupa bilangan bulat"
        )

    # Integer diterima secara langsung
    if isinstance(value, int):
        port = value

    # String hanya diterima jika berisi angka
    elif (
        isinstance(value, str)
        and value.isascii()
        and value.isdecimal()
    ):
        port = int(value)

    else:
        raise ValueError(
            "Nomor port harus berupa bilangan bulat"
        )

    if not 0 <= port <= 65535:
        raise ValueError(
            "Nomor port harus antara 0 dan 65535"
        )

    return port


# =========================================================
# BATCH VALIDATION
# =========================================================

def validate_batch_identity(batch):

    if not isinstance(batch.batch_id, str):
        raise ValueError("batch_id harus berupa teks")

    if not batch.batch_id.strip():
        raise ValueError("batch_id tidak boleh kosong")

    if len(batch.batch_id) > 128:
        raise ValueError("batch_id maksimal 128 karakter")

    if not isinstance(batch.sensor_id, str):
        raise ValueError("sensor_id harus berupa teks")

    if not batch.sensor_id.strip():
        raise ValueError("sensor_id tidak boleh kosong")

    if len(batch.sensor_id) > 128:
        raise ValueError("sensor_id maksimal 128 karakter")

    if batch.source_type not in ("LIVE", "SAMPLE"):
        raise ValueError("source_type tidak valid")

    if not batch.events:
        raise ValueError("Batch harus memiliki minimal satu event")


def register_batch(conn, batch, received_at):

    # Mendaftarkan batch jika belum tersedia
    conn.execute("""
        INSERT OR IGNORE INTO event_batches (
            batch_id,
            sensor_id,
            source_type,
            first_received_at,
            last_received_at,
            declared_event_count
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        batch.batch_id,
        batch.sensor_id,
        batch.source_type,
        received_at,
        received_at,
        len(batch.events)
    ))

    # Memeriksa identitas batch yang tersimpan
    existing_batch = conn.execute("""
        SELECT sensor_id, source_type
        FROM event_batches
        WHERE batch_id = ?
    """, (
        batch.batch_id,
    )).fetchone()

    if existing_batch is None:
        raise sqlite3.DatabaseError(
            "Batch gagal didaftarkan"
        )

    # Mencegah penggunaan batch ID oleh sensor lain
    if (
        existing_batch["sensor_id"] != batch.sensor_id
        or existing_batch["source_type"] != batch.source_type
    ):
        conn.rollback()

        raise BatchConflictError(
            "batch_id sudah digunakan oleh sensor "
            "atau source_type yang berbeda"
        )

    # Memperbarui waktu penerimaan terakhir
    conn.execute("""
        UPDATE event_batches
        SET last_received_at = ?
        WHERE batch_id = ?
    """, (
        received_at,
        batch.batch_id
    ))

    conn.commit()


# =========================================================
# EVENT VALIDATION
# =========================================================

def validate_event(item):

    if not isinstance(item, dict):
        raise ValueError("Event harus berupa JSON object")

    event_id = item.get("event_id")
    raw_event = item.get("raw_event")

    if not isinstance(event_id, str):
        raise ValueError("event_id wajib berupa teks")

    event_id = event_id.strip()

    if not event_id:
        raise ValueError("event_id tidak boleh kosong")

    if len(event_id) > 128:
        raise ValueError("event_id maksimal 128 karakter")

    if not isinstance(raw_event, dict):
        raise ValueError(
            "raw_event harus berupa JSON object"
        )

    event_type = raw_event.get("event_type")

    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("event_type wajib diisi")

    event_type = event_type.strip()

    if len(event_type) > 64:
        raise ValueError("event_type maksimal 64 karakter")

    event_time = validate_timestamp(
        raw_event.get("timestamp")
    )

    src_ip = normalize_ip(
        raw_event.get("src_ip")
    )

    dest_ip = normalize_ip(
        raw_event.get("dest_ip")
    )

    src_port = normalize_port(
        raw_event.get("src_port")
    )

    dest_port = normalize_port(
        raw_event.get("dest_port")
    )

    proto = raw_event.get("proto")

    if proto is not None and not isinstance(proto, str):
        raise ValueError("proto harus berupa teks")

    # JSON dinormalisasi untuk konsistensi perbandingan
    # event yang dikirim ulang
    raw_json = json.dumps(
        raw_event,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    )

    return {
        "event_id": event_id,
        "event_type": event_type,
        "event_time": event_time,
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": proto,
        "raw_json": raw_json
    }


# =========================================================
# EVENT STORAGE
# =========================================================

def save_event(conn, batch, event, received_at):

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
        event["event_id"],
        batch.batch_id,
        batch.source_type,
        batch.sensor_id,
        event["event_time"],
        received_at,
        event["event_type"],
        event["src_ip"],
        event["src_port"],
        event["dest_ip"],
        event["dest_port"],
        event["proto"],
        event["raw_json"]
    ))

    conn.commit()


# =========================================================
# DUPLICATE DETECTION
# =========================================================

def check_duplicate(conn, batch, event):

    existing = conn.execute("""
        SELECT sensor_id, source_type, raw_json
        FROM network_events
        WHERE event_id = ?
    """, (
        event["event_id"],
    )).fetchone()

    if existing is None:
        return "failed"

    # Duplikasi hanya diakui jika identitas dan isi event sama
    if (
        existing["sensor_id"] == batch.sensor_id
        and existing["source_type"] == batch.source_type
        and existing["raw_json"] == event["raw_json"]
    ):
        return "duplicate"

    return "conflict"


# =========================================================
# MAIN EVENT PROCESSOR
# =========================================================

def process_batch(batch):

    validate_batch_identity(batch)

    received_at = utc_now()

    results = {
        "total": len(batch.events),
        "accepted": 0,
        "duplicate": 0,
        "rejected": 0,
        "failed": 0,
        "events": []
    }

    with get_connection() as conn:

        # Mendaftarkan dan memeriksa identitas batch
        register_batch(
            conn,
            batch,
            received_at
        )

        # Memproses setiap event secara independen
        for item in batch.events:

            event_id = None
            event = None

            try:

                event = validate_event(item)
                event_id = event["event_id"]

                save_event(
                    conn,
                    batch,
                    event,
                    received_at
                )

                results["accepted"] += 1

                results["events"].append({
                    "event_id": event_id,
                    "status": "accepted"
                })

            except (TypeError, ValueError) as exc:

                conn.rollback()

                results["rejected"] += 1

                results["events"].append({
                    "event_id": event_id,
                    "status": "rejected",
                    "reason": str(exc)
                })

            except sqlite3.IntegrityError:

                conn.rollback()

                if event is not None:

                    duplicate_status = check_duplicate(
                        conn,
                        batch,
                        event
                    )

                else:
                    duplicate_status = "failed"

                if duplicate_status == "duplicate":

                    results["duplicate"] += 1

                    results["events"].append({
                        "event_id": event_id,
                        "status": "duplicate"
                    })

                elif duplicate_status == "conflict":

                    results["rejected"] += 1

                    results["events"].append({
                        "event_id": event_id,
                        "status": "rejected",
                        "reason": "event_id sudah digunakan "
                                  "oleh event berbeda"
                    })

                else:

                    results["failed"] += 1

                    results["events"].append({
                        "event_id": event_id,
                        "status": "failed",
                        "reason": "Database integrity error"
                    })

            except sqlite3.Error:

                conn.rollback()

                results["failed"] += 1

                results["events"].append({
                    "event_id": event_id,
                    "status": "failed",
                    "reason": "Database error"
                })

    return results
