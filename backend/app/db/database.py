
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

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

        # Role migration rebuilds the users table. Preserve dependent rows
        # in password_reset_codes and revoked_tokens during that operation.
        conn.execute("PRAGMA foreign_keys = OFF")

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

        # Supports efficient batch-level retention previews and maintenance.
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_batch_id
            ON network_events(batch_id)
        """)


        # TRUSTWALL USER AUTHENTICATION
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
                    CHECK(role IN ('viewer', 'security', 'admin')),
                is_active INTEGER NOT NULL DEFAULT 1,
                token_version INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        # Expand the role constraint on databases created before Admin existed.
        users_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
        ).fetchone()["sql"]
        if "('viewer', 'security', 'admin')" not in users_sql:
            conn.execute("""
                CREATE TABLE users_role_migration (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL
                        CHECK(role IN ('viewer', 'security', 'admin')),
                    is_active INTEGER NOT NULL DEFAULT 1,
                    token_version INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                INSERT INTO users_role_migration (
                    id, username, email, password_hash, role,
                    is_active, token_version, created_at, updated_at
                )
                SELECT
                    id, username, email, password_hash, role,
                    is_active, token_version, created_at, updated_at
                FROM users
            """)
            conn.execute("DROP TABLE users")
            conn.execute("ALTER TABLE users_role_migration RENAME TO users")

        # Safe migrations for databases created before email registration.
        user_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "email" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT COLLATE NOCASE")
        if "token_version" not in user_columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"
            )

        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
            ON users(email COLLATE NOCASE)
            WHERE email IS NOT NULL AND TRIM(email) <> ''
        """)

        # One-time password reset codes. Only keyed hashes are stored.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS password_reset_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                used_at TEXT,
                FOREIGN KEY(user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_password_reset_user_created
            ON password_reset_codes(user_id, created_at)
        """)

        # Persistent authentication throttling. Bucket keys are SHA-256 hashes,
        # so raw IP addresses and account identifiers are not stored.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_rate_limits (
                bucket_key TEXT PRIMARY KEY,
                window_started_at REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                blocked_until REAL NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_updated_at
            ON auth_rate_limits(updated_at)
        """)

        # Append-only security and administrative activity history.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_user_id INTEGER,
                actor_username TEXT,
                action TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT,
                details_json TEXT NOT NULL DEFAULT '{}',
                ip_hash TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(actor_user_id)
                    REFERENCES users(id)
                    ON DELETE SET NULL
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
            ON audit_logs(created_at DESC, id DESC)
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created
            ON audit_logs(actor_user_id, created_at DESC)
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created
            ON audit_logs(action, created_at DESC)
        """)

        # REVOKED JWT TOKENS
        # Workflow metadata for analyst triage. Event records remain immutable.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alert_workflow (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'new'
                    CHECK(status IN ('new', 'investigating', 'resolved', 'false_positive')),
                assigned_to TEXT,
                notes TEXT,
                updated_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(event_id)
                    REFERENCES network_events(event_id)
                    ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_alert_workflow_status
            ON alert_workflow(status)
        """)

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
        conn.execute("PRAGMA foreign_keys = ON")
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise sqlite3.IntegrityError(
                f"Database foreign-key integrity check failed: {len(violations)} violation(s)"
            )

    # Restrict the database and any live SQLite sidecar files to the service
    # account. This is safe for the single-user TrustWall deployment.
    for database_file in (
        DB_PATH,
        Path(str(DB_PATH) + "-wal"),
        Path(str(DB_PATH) + "-shm"),
    ):
        try:
            os.chmod(database_file, 0o600)
        except FileNotFoundError:
            continue

    print("Trustwall database initialized successfully.")
