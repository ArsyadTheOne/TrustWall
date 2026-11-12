
import hashlib
import json

from typing import Any


# =========================================================
# SURICATA EVE JSON ADAPTER
# =========================================================

def canonicalize_event(event: dict[str, Any]) -> str:
    """
    Mengubah event menjadi JSON konsisten
    untuk kebutuhan hashing dan identifikasi.
    """

    try:
        return json.dumps(
            event,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False
        )

    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Suricata event tidak dapat diproses sebagai JSON"
        ) from exc


# =========================================================
# EVENT ID GENERATOR
# =========================================================

def generate_event_id(
    sensor_id: str,
    event: dict[str, Any]
) -> str:

    if not isinstance(sensor_id, str) or not sensor_id.strip():
        raise ValueError("sensor_id wajib diisi")

    canonical_event = canonicalize_event(event)

    identity = sensor_id.strip() + "\n" + canonical_event

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    return f"suricata-{digest}"


# =========================================================
# EVE EVENT NORMALIZATION
# =========================================================

def normalize_eve_event(
    eve_event: dict[str, Any],
    sensor_id: str
) -> dict[str, Any]:

    if not isinstance(eve_event, dict):
        raise ValueError(
            "Suricata EVE event harus berupa JSON object"
        )

    if not isinstance(sensor_id, str) or not sensor_id.strip():
        raise ValueError("sensor_id wajib diisi")

    if len(sensor_id.strip()) > 128:
        raise ValueError(
            "sensor_id maksimal 128 karakter"
        )

    event_type = eve_event.get("event_type")

    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError(
            "Suricata event_type wajib diisi"
        )

    event_id = generate_event_id(
        sensor_id,
        eve_event
    )

    return {
        "event_id": event_id,
        "raw_event": dict(eve_event)
    }


# =========================================================
# BATCH BUILDER
# =========================================================

def build_event_batch(
    eve_events: list[dict[str, Any]],
    sensor_id: str,
    batch_id: str | None = None
) -> dict[str, Any]:

    if not isinstance(eve_events, list):
        raise ValueError(
            "eve_events harus berupa list"
        )

    if not eve_events:
        raise ValueError(
            "Minimal satu Suricata event diperlukan"
        )

    if not isinstance(sensor_id, str) or not sensor_id.strip():
        raise ValueError("sensor_id wajib diisi")

    sensor_id = sensor_id.strip()

    if len(sensor_id) > 128:
        raise ValueError(
            "sensor_id maksimal 128 karakter"
        )

    if batch_id is None:
        raise ValueError(
            "batch_id harus diberikan secara eksplisit"
        )

    if (
        not isinstance(batch_id, str)
        or not batch_id.strip()
        or len(batch_id) > 128
    ):
        raise ValueError(
            "batch_id harus berupa teks dengan panjang 1-128 karakter"
        )

    normalized_events = [
        normalize_eve_event(event, sensor_id)
        for event in eve_events
    ]

    return {
        "batch_id": batch_id,
        "sensor_id": sensor_id,
        "source_type": "LIVE",
        "events": normalized_events
    }
