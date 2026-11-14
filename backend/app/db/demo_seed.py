"""Seed fictional, isolated records for the public TrustWall demo account."""

import json
from datetime import datetime, timedelta, timezone

from backend.app.db.database import get_connection


DEMO_SENSORS = [
    {
        "sensor_id": "sensor-demo-edge-01",
        "src_ip": "192.0.2.10",
        "events": [
            ("dns", "198.51.100.53", 53, "UDP", {"dns": {"rrname": "portal.demo.test", "rrtype": "A"}}),
            ("tls", "203.0.113.20", 443, "TCP", {"tls": {"sni": "portal.demo.test", "version": "TLS 1.3"}}),
            ("http", "198.51.100.20", 80, "TCP", {"http": {"hostname": "docs.demo.test", "http_method": "GET", "url": "/status"}}),
            ("flow", "203.0.113.25", 443, "TCP", {"flow": {"pkts_toserver": 12, "pkts_toclient": 18, "bytes_toserver": 1480, "bytes_toclient": 4200}}),
            ("quic", "198.51.100.30", 443, "UDP", {"quic": {"sni": "media.demo.test", "version": "1"}}),
            ("dns", "198.51.100.53", 53, "UDP", {"dns": {"rrname": "api.demo.test", "rrtype": "AAAA"}}),
            ("anomaly", "203.0.113.40", 8443, "TCP", {"anomaly": {"type": "unusual_port_activity", "description": "Synthetic demo anomaly"}}),
            ("alert", "203.0.113.99", 4444, "TCP", {"alert": {"signature": "Demo IDS Test Signature", "category": "Test traffic", "severity": 2}}),
        ],
    },
    {
        "sensor_id": "sensor-demo-dmz-02",
        "src_ip": "192.0.2.20",
        "events": [
            ("dns", "198.51.100.53", 53, "UDP", {"dns": {"rrname": "mail.demo.test", "rrtype": "MX"}}),
            ("tls", "203.0.113.20", 443, "TCP", {"tls": {"sni": "mail.demo.test", "version": "TLS 1.3"}}),
            ("flow", "198.51.100.40", 443, "TCP", {"flow": {"pkts_toserver": 8, "pkts_toclient": 11, "bytes_toserver": 960, "bytes_toclient": 3150}}),
            ("http", "198.51.100.20", 80, "TCP", {"http": {"hostname": "updates.demo.test", "http_method": "GET", "url": "/manifest.json"}}),
            ("stats", "203.0.113.10", 9000, "UDP", {"stats": {"uptime": 86400, "capture_kernel_packets": 2400}}),
            ("alert", "203.0.113.98", 8080, "TCP", {"alert": {"signature": "Demo Web Policy Test", "category": "Test traffic", "severity": 3}}),
        ],
    },
    {
        "sensor_id": "sensor-demo-lab-03",
        "src_ip": "192.0.2.30",
        "events": [
            ("dns", "198.51.100.53", 53, "UDP", {"dns": {"rrname": "lab.demo.test", "rrtype": "A"}}),
            ("tls", "203.0.113.20", 443, "TCP", {"tls": {"sni": "lab.demo.test", "version": "TLS 1.2"}}),
            ("flow", "198.51.100.60", 22, "TCP", {"flow": {"pkts_toserver": 4, "pkts_toclient": 4, "bytes_toserver": 320, "bytes_toclient": 510}}),
            ("quic", "203.0.113.70", 443, "UDP", {"quic": {"sni": "assets.demo.test", "version": "1"}}),
            ("anomaly", "203.0.113.80", 5353, "UDP", {"anomaly": {"type": "unusual_dns_volume", "description": "Synthetic demo anomaly"}}),
            ("alert", "203.0.113.97", 3389, "TCP", {"alert": {"signature": "Demo Remote Access Test", "category": "Test traffic", "severity": 2}}),
        ],
    },
]


def seed_demo_data() -> int:
    """Insert deterministic SAMPLE events without touching LIVE records."""
    now = datetime.now(timezone.utc)
    inserted = 0

    with get_connection() as conn:
        for sensor in DEMO_SENSORS:
            sensor_id = sensor["sensor_id"]
            source_ip = sensor["src_ip"]
            events = sensor["events"]
            batch_id = f"demo-batch-{sensor_id}"

            conn.execute(
                """
                INSERT OR IGNORE INTO event_batches (
                    batch_id, sensor_id, source_type,
                    first_received_at, last_received_at, declared_event_count
                ) VALUES (?, ?, 'SAMPLE', ?, ?, ?)
                """,
                (
                    batch_id,
                    sensor_id,
                    now.isoformat(),
                    now.isoformat(),
                    len(events),
                ),
            )

            for index, (event_type, dest_ip, dest_port, proto, details) in enumerate(events):
                received_at = now - timedelta(seconds=(len(events) - index - 1) * 12)
                timestamp = received_at.isoformat()
                src_port = 53000 + index
                event_id = f"demo-{sensor_id}-{index + 1:03d}"

                raw_event = {
                    "event_type": event_type,
                    "timestamp": timestamp,
                    "src_ip": source_ip,
                    "src_port": src_port,
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    "proto": proto,
                    **details,
                }

                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO network_events (
                        event_id, batch_id, source_type, sensor_id,
                        event_time, received_at, event_type,
                        src_ip, src_port, dest_ip, dest_port,
                        proto, raw_json, processing_status
                    ) VALUES (?, ?, 'SAMPLE', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'received')
                    """,
                    (
                        event_id,
                        batch_id,
                        sensor_id,
                        timestamp,
                        timestamp,
                        event_type,
                        source_ip,
                        src_port,
                        dest_ip,
                        dest_port,
                        proto,
                        json.dumps(raw_event),
                    ),
                )
                inserted += cursor.rowcount

        conn.commit()

    return inserted
