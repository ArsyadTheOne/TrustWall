import hashlib
import hmac
import math
import time

from fastapi import HTTPException, Request

from backend.app.core.config import TRUSTWALL_RATE_LIMIT_HASH_KEY
from backend.app.core.request_context import get_client_ip
from backend.app.db.database import get_connection


def _bucket_key(action: str, scope: str, value: str) -> str:
    material = f"{action.strip().lower()}\0{scope.strip().lower()}\0{value.strip().casefold()}"
    key = (TRUSTWALL_RATE_LIMIT_HASH_KEY or "trustwall-development-rate-limit-key").encode("utf-8")
    return hmac.new(key, material.encode("utf-8"), hashlib.sha256).hexdigest()


def enforce_rate_limit(
    request: Request,
    *,
    action: str,
    identity: str | None,
    ip_limit: int,
    identity_limit: int | None,
    window_seconds: int,
    block_seconds: int,
) -> None:
    """Apply persistent, atomic rate limits without storing raw IPs or identities."""
    if (
        not action
        or isinstance(ip_limit, bool)
        or not isinstance(ip_limit, int)
        or ip_limit < 1
        or isinstance(window_seconds, bool)
        or not isinstance(window_seconds, int)
        or window_seconds < 1
        or isinstance(block_seconds, bool)
        or not isinstance(block_seconds, int)
        or block_seconds < 1
    ):
        raise ValueError("Konfigurasi rate limit tidak valid")

    client_ip = get_client_ip(request)
    buckets = [
        (_bucket_key(action, "ip", client_ip or "unknown"), ip_limit),
    ]

    if identity and identity_limit is not None:
        if (
            isinstance(identity_limit, bool)
            or not isinstance(identity_limit, int)
            or identity_limit < 1
        ):
            raise ValueError("Batas rate limit identitas tidak valid")
        buckets.append(
            (_bucket_key(action, "identity", identity), identity_limit)
        )

    now = time.time()
    blocked_until = 0.0

    with get_connection() as conn:
        conn.execute("BEGIN IMMEDIATE")

        rows = {
            key: conn.execute(
                """
                SELECT window_started_at, attempts, blocked_until
                FROM auth_rate_limits
                WHERE bucket_key = ?
                """,
                (key,),
            ).fetchone()
            for key, _limit in buckets
        }

        for key, _limit in buckets:
            row = rows[key]
            if row and float(row["blocked_until"]) > now:
                blocked_until = max(
                    blocked_until,
                    float(row["blocked_until"]),
                )

        if blocked_until > now:
            conn.rollback()
        else:
            for key, limit in buckets:
                row = rows[key]

                if row is None or now - float(row["window_started_at"]) >= window_seconds:
                    window_started_at = now
                    attempts = 1
                    bucket_blocked_until = 0.0
                else:
                    window_started_at = float(row["window_started_at"])
                    attempts = int(row["attempts"]) + 1
                    bucket_blocked_until = float(row["blocked_until"])
                    if attempts > limit:
                        bucket_blocked_until = now + block_seconds

                conn.execute(
                    """
                    INSERT INTO auth_rate_limits (
                        bucket_key, window_started_at, attempts,
                        blocked_until, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(bucket_key) DO UPDATE SET
                        window_started_at = excluded.window_started_at,
                        attempts = excluded.attempts,
                        blocked_until = excluded.blocked_until,
                        updated_at = excluded.updated_at
                    """,
                    (
                        key,
                        window_started_at,
                        attempts,
                        bucket_blocked_until,
                        now,
                    ),
                )

                if bucket_blocked_until > now:
                    blocked_until = max(blocked_until, bucket_blocked_until)

            conn.execute(
                "DELETE FROM auth_rate_limits WHERE updated_at < ?",
                (now - 7 * 24 * 60 * 60,),
            )
            conn.commit()

    if blocked_until > now:
        retry_after = max(1, math.ceil(blocked_until - now))
        raise HTTPException(
            status_code=429,
            detail="Terlalu banyak percobaan. Silakan coba kembali setelah beberapa saat.",
            headers={"Retry-After": str(retry_after)},
        )


def clear_identity_rate_limit(action: str, identity: str) -> None:
    """Clear only the successful user's identity bucket, not the shared IP bucket."""
    key = _bucket_key(action, "identity", identity)
    with get_connection() as conn:
        conn.execute(
            "DELETE FROM auth_rate_limits WHERE bucket_key = ?",
            (key,),
        )
        conn.commit()
