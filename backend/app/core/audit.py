import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import Request

from backend.app.core.config import TRUSTWALL_AUDIT_HASH_KEY
from backend.app.core.request_context import get_client_ip
from backend.app.db.database import get_connection


def hash_audit_reference(value: str | None) -> str | None:
    if not value:
        return None
    if not TRUSTWALL_AUDIT_HASH_KEY:
        return None
    return hmac.new(
        TRUSTWALL_AUDIT_HASH_KEY.encode("utf-8"),
        value.strip().casefold().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _request_ip_hash(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    address = get_client_ip(request)
    if not address or address == "unknown":
        return None
    if not TRUSTWALL_AUDIT_HASH_KEY:
        return None
    return hmac.new(
        TRUSTWALL_AUDIT_HASH_KEY.encode("utf-8"),
        address.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def record_audit_event(
    conn,
    *,
    action: str,
    resource_type: str,
    actor_user_id: int | None = None,
    actor_username: str | None = None,
    resource_id: str | int | None = None,
    details: dict[str, Any] | None = None,
    request: Request | None = None,
) -> None:
    """Append one audit record using the caller's transaction.

    Secrets, access tokens, password values, and raw client IP addresses must
    never be placed in details or resource_id.
    """
    if not action or len(action) > 100:
        raise ValueError("Audit action tidak valid")
    if not resource_type or len(resource_type) > 100:
        raise ValueError("Audit resource_type tidak valid")

    payload = details or {}
    if not isinstance(payload, dict):
        raise ValueError("Audit details harus berupa object")

    details_json = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    if len(details_json) > 8192:
        raise ValueError("Audit details melebihi batas ukuran")

    conn.execute(
        """
        INSERT INTO audit_logs (
            actor_user_id, actor_username, action, resource_type,
            resource_id, details_json, ip_hash, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor_user_id,
            actor_username[:128] if actor_username else None,
            action,
            resource_type,
            str(resource_id)[:128] if resource_id is not None else None,
            details_json,
            _request_ip_hash(request),
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def write_audit_event(**kwargs) -> None:
    """Persist standalone security events such as failed login attempts."""
    with get_connection() as conn:
        record_audit_event(conn, **kwargs)
        conn.commit()
