import json
from datetime import datetime, timezone
from typing import Any, Literal
from fastapi import APIRouter, Query, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from backend.app.db.database import get_connection
from backend.app.core.audit import record_audit_event
from backend.app.services.system_health import collect_system_health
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

    # Akun viewer hanya menerima data simulasi. Pembatasan ini berlaku di API,
    # bukan hanya pada filter tampilan frontend.
    where = ""
    if current_user["role"] not in ("security", "admin"):
        where = "WHERE source_type = 'SAMPLE' AND event_id LIKE 'demo-%' AND event_type != 'alert'"

    with get_connection() as conn:

        row = conn.execute(f"""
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
            {where}
        """).fetchone()

        event_types = conn.execute(f"""
            SELECT event_type, COUNT(*) AS total
            FROM network_events
            {where}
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

    if current_user['role'] not in ('security', 'admin'):
        conditions.append("event_type != 'alert'")
        conditions.append("source_type = 'SAMPLE'")
        conditions.append("event_id LIKE 'demo-%'")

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

class AlertWorkflowUpdate(BaseModel):
    status: Literal["new", "investigating", "resolved", "false_positive"] | None = None
    assigned_to: str | None = Field(default=None, max_length=128)
    notes: str | None = Field(default=None, max_length=2000)

    model_config = {"extra": "forbid"}


@router.get("/alerts")
def get_alerts(
    sensor_id: str | None = None,
    source_type: str | None = None,
    q: str | None = None,
    severity: str | None = None,
    workflow_status: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(require_roles('security'))
):
    conditions = ["ne.event_type = 'alert'"]
    params: list[Any] = []

    if sensor_id:
        conditions.append("ne.sensor_id = ?")
        params.append(sensor_id)

    if source_type:
        if source_type not in ("LIVE", "SAMPLE"):
            raise HTTPException(status_code=422, detail="source_type tidak valid")
        conditions.append("ne.source_type = ?")
        params.append(source_type)

    if q:
        search = f"%{q.strip()}%"
        conditions.append("""(
            ne.event_id LIKE ? OR ne.src_ip LIKE ? OR ne.dest_ip LIKE ?
            OR json_extract(ne.raw_json, '$.alert.signature') LIKE ?
            OR json_extract(ne.raw_json, '$.alert.category') LIKE ?
        )""")
        params.extend([search] * 5)

    if severity:
        severity_value = severity.strip().lower()
        severity_map = {"critical": "0", "high": "1", "medium": "2", "low": "3", "informational": "4", "info": "4"}
        severity_value = severity_map.get(severity_value, severity_value)
        if severity_value not in {"0", "1", "2", "3", "4"}:
            raise HTTPException(status_code=422, detail="severity tidak valid")
        conditions.append("CAST(json_extract(ne.raw_json, '$.alert.severity') AS TEXT) = ?")
        params.append(severity_value)

    if workflow_status:
        allowed_statuses = {"new", "investigating", "resolved", "false_positive"}
        if workflow_status not in allowed_statuses:
            raise HTTPException(status_code=422, detail="workflow_status tidak valid")
        conditions.append("COALESCE(aw.status, 'new') = ?")
        params.append(workflow_status)

    where = "WHERE " + " AND ".join(conditions)
    select_from = """
        FROM network_events ne
        LEFT JOIN alert_workflow aw ON aw.event_id = ne.event_id
    """

    with get_connection() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) {select_from} {where}", params
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT ne.*,
                   COALESCE(aw.status, 'new') AS workflow_status,
                   aw.assigned_to,
                   aw.notes AS workflow_notes,
                   aw.updated_by AS workflow_updated_by,
                   aw.updated_at AS workflow_updated_at
            {select_from}
            {where}
            ORDER BY ne.id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

    items = []
    for row in rows:
        event = serialize_event(row)
        raw_event = event.get("raw_event", {})
        event["alert"] = raw_event.get("alert", {}) if isinstance(raw_event, dict) else {}
        items.append(event)

    return {
        "success": True,
        "pagination": {"total": total, "limit": limit, "offset": offset},
        "items": items,
    }


@router.patch("/alerts/{event_id}/workflow")
def update_alert_workflow(
    event_id: str,
    body: AlertWorkflowUpdate,
    request: Request,
    current_user: dict = Depends(require_roles('security')),
):
    if not body.model_fields_set:
        raise HTTPException(status_code=422, detail="Tidak ada perubahan yang dikirim")

    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        exists = conn.execute(
            "SELECT 1 FROM network_events WHERE event_id = ? AND event_type = 'alert'",
            (event_id,),
        ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="Alert tidak ditemukan")

        current = conn.execute(
            "SELECT status, assigned_to, notes, created_at FROM alert_workflow WHERE event_id = ?",
            (event_id,),
        ).fetchone()

        current_status = current["status"] if current else "new"
        current_assignee = current["assigned_to"] if current else None
        current_notes = current["notes"] if current else None
        created_at = current["created_at"] if current else now

        next_status = body.status if body.status is not None else current_status
        next_assignee = current_assignee
        next_notes = current_notes

        if "assigned_to" in body.model_fields_set:
            next_assignee = body.assigned_to.strip() if body.assigned_to and body.assigned_to.strip() else None
        if "notes" in body.model_fields_set:
            next_notes = body.notes.strip() if body.notes and body.notes.strip() else None

        conn.execute("""
            INSERT INTO alert_workflow (
                event_id, status, assigned_to, notes, updated_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                status = excluded.status,
                assigned_to = excluded.assigned_to,
                notes = excluded.notes,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at
        """, (
            event_id, next_status, next_assignee, next_notes,
            current_user["username"], created_at, now,
        ))
        record_audit_event(
            conn,
            action="security.alert_workflow_updated",
            resource_type="network_event",
            resource_id=event_id,
            actor_user_id=current_user["id"],
            actor_username=current_user["username"],
            details={
                "status_before": current_status,
                "status_after": next_status,
                "assigned_to_before": current_assignee,
                "assigned_to_after": next_assignee,
                "notes_changed": next_notes != current_notes,
            },
            request=request,
        )
        conn.commit()

    return {
        "success": True,
        "event_id": event_id,
        "workflow": {
            "status": next_status,
            "assigned_to": next_assignee,
            "notes": next_notes,
            "updated_by": current_user["username"],
            "updated_at": now,
        },
    }


# =========================================================
# SENSOR MONITORING
# =========================================================

@router.get("/sensors")
def get_sensors(current_user: dict = Depends(get_current_user)):

    where = ""
    if current_user["role"] not in ("security", "admin"):
        where = "WHERE source_type = 'SAMPLE' AND event_id LIKE 'demo-%' AND event_type != 'alert'"

    with get_connection() as conn:

        rows = conn.execute(f"""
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

                MAX(
                    CASE WHEN source_type = 'LIVE'
                    THEN received_at END
                ) AS last_live_seen,

                MAX(
                    CASE WHEN source_type = 'SAMPLE'
                    THEN received_at END
                ) AS last_sample_seen,

                CASE
                    WHEN SUM(
                        CASE WHEN source_type = 'LIVE'
                        THEN 1 ELSE 0 END
                    ) = 0
                    THEN 'sample'
                    WHEN (
                        julianday('now') -
                        julianday(MAX(
                            CASE WHEN source_type = 'LIVE'
                            THEN received_at END
                        ))
                    ) * 86400 <= 90
                    THEN 'online'
                    ELSE 'offline'
                END AS status,

                CASE
                    WHEN SUM(
                        CASE WHEN source_type = 'LIVE'
                        THEN 1 ELSE 0 END
                    ) > 0
                    THEN 'live'
                    ELSE 'sample'
                END AS sensor_type

            FROM network_events
            {where}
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

        if current_user["role"] in ("security", "admin"):
            total = conn.execute("""
                SELECT COUNT(*) FROM network_events
            """).fetchone()[0]

            alerts = conn.execute("""
                SELECT COUNT(*) FROM network_events
                WHERE event_type = 'alert'
            """).fetchone()[0]

            batches = conn.execute("""
                SELECT COUNT(*) FROM event_batches
            """).fetchone()[0]
        else:
            # Statistik viewer dihitung hanya dari event SAMPLE non-alert.
            total = conn.execute("""
                SELECT COUNT(*) FROM network_events
                WHERE source_type = 'SAMPLE' AND event_id LIKE 'demo-%' AND event_type != 'alert'
            """).fetchone()[0]

            alerts = 0

            batches = conn.execute("""
                SELECT COUNT(DISTINCT batch_id) FROM network_events
                WHERE source_type = 'SAMPLE' AND event_id LIKE 'demo-%' AND event_type != 'alert'
            """).fetchone()[0]

    detailed_health = None
    status_value = "healthy"
    if current_user["role"] in ("security", "admin"):
        with get_connection() as conn:
            detailed_health = collect_system_health(conn)
        status_value = detailed_health["status"]

    response = {
        "success": True,
        "status": status_value,
        "database": "connected",
        "application": "TrustWall",
        "metrics": {
            "total_events": total,
            "total_alerts": alerts,
            "total_batches": batches
        }
    }
    if detailed_health is not None:
        response["system"] = detailed_health
    return response
