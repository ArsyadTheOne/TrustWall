import json

from typing import Any
from fastapi import APIRouter, Query, Depends

from backend.app.db.database import get_connection
from backend.app.core.auth import get_current_user, require_roles


router = APIRouter(
    prefix="/api/v1",
    tags=["Dashboard"]
)


def serialize_event(row):
    item = dict(row)

    try:
        item["raw_event"] = json.loads(
            item.pop("raw_json")
        )
    except (ValueError, TypeError):
        item["raw_event"] = {}

    return item


# =========================================================
# DASHBOARD SUMMARY
# =========================================================

@router.get("/dashboard/summary")
def dashboard_summary(current_user: dict = Depends(get_current_user)):

    with get_connection() as conn:

        row = conn.execute("""
            SELECT
                COUNT(*) AS total_events,

                SUM(
                    CASE WHEN event_type = 'alert'
                    THEN 1 ELSE 0 END
                ) AS total_alerts,

                SUM(
                    CASE WHEN source_type = 'LIVE'
                    THEN 1 ELSE 0 END
                ) AS live_events,

                SUM(
                    CASE WHEN source_type = 'SAMPLE'
                    THEN 1 ELSE 0 END
                ) AS sample_events,

                COUNT(DISTINCT sensor_id) AS total_sensors,

                SUM(
                    CASE
                    WHEN julianday(received_at) >=
                    julianday('now', '-24 hours')
                    THEN 1 ELSE 0 END
                ) AS events_last_24h,

                MAX(received_at) AS last_event_at

            FROM network_events
        """).fetchone()

        event_types = conn.execute("""
            SELECT event_type, COUNT(*) AS total
            FROM network_events
            GROUP BY event_type
            ORDER BY total DESC
        """).fetchall()

    return {
        "success": True,
        "summary": dict(row),
        "event_distribution": [
            dict(item) for item in event_types
        ]
    }


# =========================================================
# NETWORK EVENTS
# =========================================================

@router.get("/events")
def get_events(
    event_type: str | None = None,
    source_type: str | None = None,
    sensor_id: str | None = None,
    q: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user)
):

    conditions = []
    params: list[Any] = []

    if current_user['role'] != 'security':
        conditions.append("event_type != 'alert'")

    if event_type:
        conditions.append("event_type = ?")
        params.append(event_type)

    if source_type:
        if source_type not in ("LIVE", "SAMPLE"):
            return {
                "success": False,
                "message": "source_type tidak valid"
            }

        conditions.append("source_type = ?")
        params.append(source_type)

    if sensor_id:
        conditions.append("sensor_id = ?")
        params.append(sensor_id)

    if q:
        conditions.append("""
            (
                event_id LIKE ?
                OR src_ip LIKE ?
                OR dest_ip LIKE ?
                OR proto LIKE ?
            )
        """)

        search = f"%{q.strip()}%"
        params.extend([search] * 4)

    where = (
        "WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    with get_connection() as conn:

        total = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM network_events
            {where}
            """,
            params
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT *
            FROM network_events
            {where}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset]
        ).fetchall()

    return {
        "success": True,
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset
        },
        "items": [
            serialize_event(row) for row in rows
        ]
    }


# =========================================================
# SECURITY ALERTS
# =========================================================

@router.get("/alerts")
def get_alerts(
    sensor_id: str | None = None,
    source_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(require_roles('security'))
):

    conditions = ["event_type = 'alert'"]
    params: list[Any] = []

    if sensor_id:
        conditions.append("sensor_id = ?")
        params.append(sensor_id)

    if source_type:
        if source_type not in ("LIVE", "SAMPLE"):
            return {
                "success": False,
                "message": "source_type tidak valid"
            }

        conditions.append("source_type = ?")
        params.append(source_type)

    where = "WHERE " + " AND ".join(conditions)

    with get_connection() as conn:

        total = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM network_events
            {where}
            """,
            params
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT *
            FROM network_events
            {where}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset]
        ).fetchall()

    items = []

    for row in rows:

        event = serialize_event(row)
        raw_event = event.get("raw_event", {})

        event["alert"] = (
            raw_event.get("alert", {})
            if isinstance(raw_event, dict)
            else {}
        )

        items.append(event)

    return {
        "success": True,
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset
        },
        "items": items
    }


# =========================================================
# SENSOR MONITORING
# =========================================================

@router.get("/sensors")
def get_sensors(current_user: dict = Depends(get_current_user)):

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT
                sensor_id,
                COUNT(*) AS total_events,

                SUM(
                    CASE WHEN source_type = 'LIVE'
                    THEN 1 ELSE 0 END
                ) AS live_events,

                SUM(
                    CASE WHEN source_type = 'SAMPLE'
                    THEN 1 ELSE 0 END
                ) AS sample_events,

                MAX(received_at) AS last_seen,

                CASE
                    WHEN (
                        julianday('now') -
                        julianday(MAX(received_at))
                    ) * 86400 <= 90
                    THEN 'online'
                    ELSE 'offline'
                END AS status

            FROM network_events
            GROUP BY sensor_id
            ORDER BY last_seen DESC
        """).fetchall()

    return {
        "success": True,
        "total_sensors": len(rows),
        "items": [
            dict(row) for row in rows
        ]
    }


# =========================================================
# SYSTEM HEALTH
# =========================================================

@router.get("/system/health")
def system_health(current_user: dict = Depends(get_current_user)):

    with get_connection() as conn:

        total = conn.execute("""
            SELECT COUNT(*)
            FROM network_events
        """).fetchone()[0]

        alerts = conn.execute("""
            SELECT COUNT(*)
            FROM network_events
            WHERE event_type = 'alert'
        """).fetchone()[0]

        batches = conn.execute("""
            SELECT COUNT(*)
            FROM event_batches
        """).fetchone()[0]

    return {
        "success": True,
        "status": "healthy",
        "database": "connected",
        "application": "TrustWall",
        "metrics": {
            "total_events": total,
            "total_alerts": alerts,
            "total_batches": batches
        }
    }
