import sys

from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pwdlib import PasswordHash

from backend.app.db.database import (
    init_db,
    get_connection
)


password_hasher = PasswordHash.recommended()


def create_user(username, role):

    if len(username) < 3 or len(username) > 64:
        raise ValueError("Username harus 3-64 karakter.")

    if not username.replace("_", "").isalnum():
        raise ValueError("Username hanya boleh memakai huruf, angka, dan underscore.")

    while True:
        password = getpass(f"Password {username}: ")

        if len(password) < 12:
            print("Password minimal 12 karakter.")
            continue

        confirmation = getpass("Ulangi password: ")

        if password != confirmation:
            print("Password tidak cocok.")
            continue

        break

    password_hash = password_hasher.hash(password)

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:

        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing:
            raise ValueError(
                f"Username '{username}' sudah tersedia."
            )

        conn.execute("""
            INSERT INTO users (
                username,
                password_hash,
                role,
                is_active,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, 1, ?, ?)
        """, (
            username,
            password_hash,
            role,
            now,
            now
        ))

        conn.commit()

    print(f"AKUN {role.upper()} BERHASIL DIBUAT.")


def main():

    init_db()

    print("\n================================")
    print("TRUSTWALL DEMO USER SETUP")
    print("================================")

    viewer = input("Username Demo Viewer [viewer]: ").strip() or "viewer"
    create_user(viewer, "viewer")

    security = input(
        "Username IT Security Demo [security]: "
    ).strip() or "security"

    if viewer.lower() == security.lower():
        raise ValueError("Kedua username harus berbeda.")

    create_user(security, "security")

    print("\n================================")
    print("DEMO ACCOUNTS READY")
    print("================================")


if __name__ == "__main__":
    main()
