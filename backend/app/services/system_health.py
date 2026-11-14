import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from backend.app.core.config import APP_ENV, FRONTEND_DIST_PATH, PROJECT_ROOT
from backend.app.db import database


# Local development uses per-user systemd units. Cloud production uses
# system-wide units so service health reflects the actual VM deployment.
SYSTEMD_USER_SCOPE = os.getenv(
    "TRUSTWALL_SYSTEMD_SCOPE",
    "user" if APP_ENV != "production" else "system",
).strip().lower() == "user"


def _read_cpu_counters() -> tuple[int, int] | None:
    try:
        with open("/proc/stat", "r", encoding="utf-8") as stream:
            fields = stream.readline().split()
        if not fields or fields[0] != "cpu":
            return None
        values = [int(value) for value in fields[1:]]
        total = sum(values)
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return total, idle
    except (OSError, ValueError, IndexError):
        return None


def _cpu_percent() -> float | None:
    first = _read_cpu_counters()
    if first is None:
        return None
    time.sleep(0.05)
    second = _read_cpu_counters()
    if second is None:
        return None
    total_delta = second[0] - first[0]
    idle_delta = second[1] - first[1]
    if total_delta <= 0:
        return None
    return round(max(0.0, min(100.0, (1 - idle_delta / total_delta) * 100)), 1)


def _memory_metrics() -> dict | None:
    try:
        values = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as stream:
            for line in stream:
                key, raw = line.split(":", 1)
                parts = raw.strip().split()
                if parts and key in {"MemTotal", "MemAvailable"}:
                    values[key] = int(parts[0]) * 1024
        total = values["MemTotal"]
        available = values["MemAvailable"]
        used = max(0, total - available)
        return {
            "total_bytes": total,
            "available_bytes": available,
            "used_bytes": used,
            "used_percent": round(used / total * 100, 1) if total else None,
        }
    except (OSError, ValueError, KeyError, IndexError):
        return None


def _service_state(unit: str, user_service: bool = True) -> dict:
    command = ["systemctl"]
    if user_service:
        command.append("--user")
    command.extend([
        "show",
        unit,
        "-p", "ActiveState",
        "-p", "SubState",
        "-p", "MainPID",
        "-p", "NRestarts",
    ])
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if result.returncode != 0:
            return {"status": "unknown", "error": "service_manager_unavailable"}
        values = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value
        return {
            "status": values.get("ActiveState", "unknown"),
            "substate": values.get("SubState", "unknown"),
            "pid": int(values.get("MainPID", "0") or 0),
            "restart_count": int(values.get("NRestarts", "0") or 0),
        }
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"status": "unknown", "error": "service_check_failed"}


def _checkpoint_metrics() -> dict:
    eve_path = Path(os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json")).expanduser().resolve()
    checkpoint_value = os.getenv(
        "SURICATA_CHECKPOINT_PATH",
        "data/suricata-eve.checkpoint.json",
    )
    checkpoint_path = Path(checkpoint_value).expanduser()
    if not checkpoint_path.is_absolute():
        checkpoint_path = PROJECT_ROOT / checkpoint_path

    try:
        eve_stat = eve_path.stat()
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        offset = int(checkpoint.get("offset", -1))
        inode_match = (
            checkpoint.get("source_inode") == eve_stat.st_ino
            and checkpoint.get("source_device") == eve_stat.st_dev
            and checkpoint.get("source_path") == str(eve_path.resolve())
        )
        if offset < 0:
            raise ValueError("invalid checkpoint offset")
        offset_within_source = offset <= eve_stat.st_size
        checkpoint_healthy = inode_match and offset_within_source
        backlog = max(0, eve_stat.st_size - offset) if checkpoint_healthy else None
        return {
            "status": "healthy" if checkpoint_healthy else "degraded",
            "source_exists": True,
            "checkpoint_exists": True,
            "source_inode_match": inode_match,
            "offset_within_source": offset_within_source,
            "offset_bytes": offset,
            "source_size_bytes": eve_stat.st_size,
            "backlog_bytes": backlog,
            "eve_last_write_age_seconds": round(max(0, time.time() - eve_stat.st_mtime), 1),
            "checkpoint_age_seconds": round(max(0, time.time() - checkpoint_path.stat().st_mtime), 1),
        }
    except FileNotFoundError:
        return {
            "status": "unavailable",
            "source_exists": eve_path.exists(),
            "checkpoint_exists": checkpoint_path.exists(),
        }
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {
            "status": "degraded",
            "source_exists": eve_path.exists(),
            "checkpoint_exists": checkpoint_path.exists(),
            "error": "checkpoint_or_source_invalid",
        }


def collect_system_health(conn) -> dict:
    db_path = database.DB_PATH
    disk = shutil.disk_usage(db_path.parent)
    page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
    page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
    freelist_count = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
    journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]

    db_bytes = db_path.stat().st_size if db_path.exists() else 0
    wal_path = Path(str(db_path) + "-wal")
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0

    cpu = _cpu_percent()
    memory = _memory_metrics()
    checkpoint = _checkpoint_metrics()

    if APP_ENV == "production":
        dashboard_service = {
            "status": "active" if (FRONTEND_DIST_PATH / "index.html").is_file() else "failed",
            "mode": "static_frontend_served_by_backend",
        }
    else:
        dashboard_service = _service_state("trustwall-dashboard.service")

    backend_service = (
        _service_state("trustwall-backend.service", user_service=SYSTEMD_USER_SCOPE)
        if APP_ENV == "production"
        else {"status": "active"}
    )
    ollama_unit = (
        "trustwall-ollama.service"
        if SYSTEMD_USER_SCOPE
        else "ollama.service"
    )

    services = {
        "backend": backend_service,
        "dashboard": dashboard_service,
        "collector": _service_state(
            "trustwall-suricata-runner.service",
            user_service=SYSTEMD_USER_SCOPE,
        ),
        "suricata": _service_state("suricata.service", user_service=False),
        "ollama": _service_state(
            ollama_unit,
            user_service=SYSTEMD_USER_SCOPE,
        ),
    }

    core_services = ("backend", "dashboard", "collector", "suricata")
    core_failures = [
        name for name in core_services
        if services[name]["status"] != "active"
    ]
    if checkpoint["status"] != "healthy":
        core_failures.append("collector_checkpoint")

    disk_percent = round(disk.used / disk.total * 100, 1) if disk.total else None
    warnings = []
    if disk_percent is not None and disk_percent >= 85:
        warnings.append("disk_usage_high")
    if memory and memory["used_percent"] is not None and memory["used_percent"] >= 90:
        warnings.append("memory_usage_high")
    if services["ollama"]["status"] != "active":
        warnings.append("ai_runtime_unavailable")

    overall = "degraded" if core_failures or (disk_percent is not None and disk_percent >= 95) else "healthy"

    return {
        "status": overall,
        "checked_at": time.time(),
        "cpu": {
            "usage_percent": cpu,
            "load_average": list(os.getloadavg()) if hasattr(os, "getloadavg") else None,
        },
        "memory": memory,
        "disk": {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "used_percent": disk_percent,
        },
        "database": {
            "status": "connected",
            "size_bytes": db_bytes,
            "wal_size_bytes": wal_bytes,
            "page_count": page_count,
            "page_size": page_size,
            "free_pages": freelist_count,
            "journal_mode": str(journal_mode).lower(),
        },
        "collector": checkpoint,
        "services": services,
        "core_failures": core_failures,
        "warnings": warnings,
    }
