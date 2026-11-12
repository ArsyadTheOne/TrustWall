
import sqlite3
from contextlib import contextmanager

from backend.app.core.config import DB_PATH


# Membuat koneksi database SQLite
@contextmanager
def get_connection():

    # Membuat folder database jika belum tersedia
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        str(DB_PATH),
        timeout=30
    )

    # Menghasilkan data dalam format yang mudah dibaca
    connection.row_factory = sqlite3.Row

    # Mengaktifkan foreign key
    connection.execute(
        "PRAGMA foreign_keys = ON"
    )

    # Menunggu jika database sedang digunakan
    connection.execute(
        "PRAGMA busy_timeout = 30000"
    )

    try:
        yield connection

    finally:
        connection.close()


# Inisialisasi database dan pembuatan tabel
def init_db():

    with get_connection() as conn:

        # Mengaktifkan Write-Ahead Logging
        conn.execute(
            "PRAGMA journal_mode = WAL"
        )

        # Tabel untuk mencatat batch event
        conn.execute("""
            CREATE TABLE IF NOT EXISTS event_batches (

                batch_id TEXT PRIMARY KEY,

                sensor_id TEXT NOT NULL,

                source_type TEXT NOT NULL,

                first_received_at TEXT NOT NULL,

                last_received_at TEXT NOT NULL,

                declared_event_count INTEGER NOT NULL

            )
        """)

        # Tabel utama penyimpanan Network Events
        conn.execute("""
            CREATE TABLE IF NOT EXISTS network_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                event_id TEXT NOT NULL UNIQUE,

                batch_id TEXT NOT NULL,

                source_type TEXT NOT NULL,

                sensor_id TEXT NOT NULL,

                event_time TEXT,

                received_at TEXT NOT NULL,

                event_type TEXT NOT NULL,

                src_ip TEXT,

                src_port INTEGER,

                dest_ip TEXT,

                dest_port INTEGER,

                proto TEXT,

                raw_json TEXT NOT NULL,

                processing_status TEXT NOT NULL
                    DEFAULT 'received',

                FOREIGN KEY (batch_id)
                    REFERENCES event_batches(batch_id)

            )
        """)

        # Index berdasarkan waktu penerimaan
        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_events_received_at
            ON network_events(received_at)
        """)

        # Index berdasarkan sumber event
        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_events_source_type
            ON network_events(source_type)
        """)

        # Index berdasarkan jenis event
        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_events_event_type
            ON network_events(event_type)
        """)


        # TRUSTWALL USER AUTHENTICATION
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
                    CHECK(role IN ('viewer', 'security')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        # REVOKED JWT TOKENS
        conn.execute("""
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                jti TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                revoked_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_revoked_tokens_expires_at
            ON revoked_tokens(expires_at)
        """)

        conn.commit()

    print("Trustwall database initialized successfully.")
