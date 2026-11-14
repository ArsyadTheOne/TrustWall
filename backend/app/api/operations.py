import json

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.core.auth import require_roles
from backend.app.core.config import TRUSTWALL_EVENT_RETENTION_DAYS
from backend.app.db.database import get_connection
from backend.app.services.retention import build_retention_preview


router = APIRouter(
    prefix="/api/v1",
    tags=["Administration and Operations"],
)


@router.get("/admin/audit-logs")
def list_audit_logs(
    action: str | None = Query(default=None, min_length=1, max_length=100),
    actor_user_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(require_roles("admin")),
):
    conditions = []
    params = []

    if action:
        conditions.append("action = ?")
        params.append(action.strip())

    if actor_user_id is not None:
        conditions.append("actor_user_id = ?")
        params.append(actor_user_id)

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    with get_connection() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM audit_logs {where}",
            params,
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT id, actor_user_id, actor_username, action,
                   resource_type, resource_id, details_json, created_at
            FROM audit_logs
            {where}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

    items = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json"))
        except (ValueError, TypeError):
            item["details"] = {}
            item.pop("details_json", None)
        items.append(item)

    return {
        "success": True,
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset,
        },
        "items": items,
    }


@router.get("/admin/maintenance/retention/preview")
def retention_preview(
    days: int = Query(
        default=TRUSTWALL_EVENT_RETENTION_DAYS,
        ge=30,
        le=3650,
    ),
    source_type: str | None = Query(default=None),
    current_user: dict = Depends(require_roles("admin")),
):
    try:
        return build_retention_preview(days, source_type)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
