
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from backend.app.core.config import DB_PATH



@contextmanager
def get_connection():


    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        str(DB_PATH),
        timeout=30
    )


    connection.row_factory = sqlite3.Row


    connection.execute(
        "PRAGMA foreign_keys = ON"
    )


    connection.execute(
        "PRAGMA busy_timeout = 30000"
    )

    try:
        yield connection

    finally:
        connection.close()



def init_db():

    with get_connection() as conn:



        conn.execute("PRAGMA foreign_keys = OFF")


        conn.execute(
            "PRAGMA journal_mode = WAL"
        )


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


        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_events_received_at
            ON network_events(received_at)
        """)


        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_events_source_type
            ON network_events(source_type)
        """)


        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_events_event_type
            ON network_events(event_type)
        """)


        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_batch_id
            ON network_events(batch_id)
        """)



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
