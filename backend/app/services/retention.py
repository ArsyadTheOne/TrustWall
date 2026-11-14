from datetime import datetime, timedelta, timezone

from backend.app.db.database import get_connection


def build_retention_preview(days: int, source_type: str | None = None) -> dict:
    if isinstance(days, bool) or not isinstance(days, int) or not 30 <= days <= 3650:
        raise ValueError("Retensi harus antara 30 dan 3650 hari")
    if source_type not in (None, "LIVE", "SAMPLE"):
        raise ValueError("source_type harus LIVE atau SAMPLE")

    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=days)).isoformat()
    source_filter = "AND source_type = ?" if source_type else ""
    params = [cutoff]
    if source_type:
        params.append(source_type)

    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT source_type, event_type, COUNT(*) AS total,
                   MIN(received_at) AS oldest_event,
                   MAX(received_at) AS newest_event
            FROM network_events
            WHERE julianday(received_at) < julianday(?)
              {source_filter}
            GROUP BY source_type, event_type
            ORDER BY source_type, event_type
            """,
            params,
        ).fetchall()

        event_count = sum(int(row["total"]) for row in rows)

        batch_source_filter = "AND source_type = ?" if source_type else ""
        batch_params = [cutoff]
        if source_type:
            batch_params.append(source_type)
        batch_params.append(cutoff)

        # Aggregate once over the event set. Avoid correlated EXISTS scans
        # against every batch, which become quadratic as the event store grows.
        eligible_batches = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM (
                SELECT batch_id
                FROM network_events
                WHERE julianday(received_at) < julianday(?)
                  {batch_source_filter}
                GROUP BY batch_id
                HAVING MAX(julianday(received_at)) < julianday(?)
            ) eligible
            """,
            batch_params,
        ).fetchone()[0]

        workflow_count = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM alert_workflow aw
            JOIN network_events ne ON ne.event_id = aw.event_id
            WHERE julianday(ne.received_at) < julianday(?)
              {source_filter.replace('source_type', 'ne.source_type')}
            """,
            params,
        ).fetchone()[0]

    return {
        "success": True,
        "mode": "dry_run_only",
        "deletion_performed": False,
        "retention_days": days,
        "source_type": source_type or "ALL",
        "cutoff_utc": cutoff,
        "candidate_event_count": event_count,
        "candidate_workflow_count": int(workflow_count),
        "eligible_batch_count": int(eligible_batches),
        "breakdown": [dict(row) for row in rows],
        "policy_note": (
            "Laporan ini hanya menghitung kandidat. Tidak ada event, batch, "
            "atau workflow yang dihapus. Retensi LIVE belum diaktifkan."
        ),
    }
