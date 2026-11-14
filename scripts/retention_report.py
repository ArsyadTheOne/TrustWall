#!/usr/bin/env python3
"""Generate a read-only TrustWall event-retention preview."""

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.config import TRUSTWALL_EVENT_RETENTION_DAYS
from backend.app.services.retention import build_retention_preview


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Preview old TrustWall events without deleting any data."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=TRUSTWALL_EVENT_RETENTION_DAYS,
        help="Retention period in days (30-3650).",
    )
    parser.add_argument(
        "--source-type",
        choices=("LIVE", "SAMPLE"),
        default=None,
        help="Optionally preview only LIVE or SAMPLE events.",
    )
    args = parser.parse_args()
    report = build_retention_preview(args.days, args.source_type)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
