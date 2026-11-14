import hmac
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from backend.app.core.audit import (
    hash_audit_reference,
    record_audit_event,
    write_audit_event,
)
from backend.app.core.auth import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from backend.app.core.config import (
    ACCESS_TOKEN_MINUTES,
    AUTH_COOKIE_ENABLED,
    AUTH_COOKIE_NAME,
    JWT_SECRET,
)
from backend.app.core.email_service import (
    email_service_configured,
    send_password_reset_email,
)
from backend.app.db.database import get_connection
from backend.app.core.rate_limit import (
    clear_identity_rate_limit,
    enforce_rate_limit,
)


router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Authentication"]
)

EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,64}$")

# Limits are intentionally generous for a small deployment. A successful
# login clears the identity bucket, while the shared IP bucket remains active.
LOGIN_IP_LIMIT = 120
LOGIN_IDENTITY_LIMIT = 10
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_BLOCK_SECONDS = 15 * 60

REGISTER_IP_LIMIT = 30
REGISTER_IDENTITY_LIMIT = 5
REGISTER_WINDOW_SECONDS = 60 * 60
REGISTER_BLOCK_SECONDS = 60 * 60

PASSWORD_RESET_IP_LIMIT = 30
PASSWORD_RESET_IDENTITY_LIMIT = 3
PASSWORD_RESET_WINDOW_SECONDS = 60 * 60
PASSWORD_RESET_BLOCK_SECONDS = 60 * 60

PASSWORD_RESET_CONFIRM_IP_LIMIT = 60
PASSWORD_RESET_CONFIRM_IDENTITY_LIMIT = 10
PASSWORD_RESET_CONFIRM_WINDOW_SECONDS = 15 * 60
PASSWORD_RESET_CONFIRM_BLOCK_SECONDS = 15 * 60

# Perform the same Argon2 verification work for unknown and inactive accounts
# to reduce username/email enumeration through response timing.
DUMMY_PASSWORD_HASH = hash_password(
    "TrustWall-Dummy-Password-For-Unknown-Accounts-Only"
)


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    model_config = {"extra": "forbid"}


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=6, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    password_confirmation: str = Field(min_length=12, max_length=256)

    model_config = {"extra": "forbid"}


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)

    model_config = {"extra": "forbid"}


class PasswordResetConfirmRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    password: str = Field(min_length=12, max_length=256)
    password_confirmation: str = Field(min_length=12, max_length=256)

    model_config = {"extra": "forbid"}


class AdminUserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=6, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern=r"^(viewer|security|admin)$")

    model_config = {"extra": "forbid"}


class AdminUserUpdateRequest(BaseModel):
    role: str | None = Field(default=None, pattern=r"^(viewer|security|admin)$")
    is_active: bool | None = None

    model_config = {"extra": "forbid"}


def _normalise_email(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Format email tidak valid.")
    return email


def _reset_code_hash(user_id: int, code: str) -> str:
    if not JWT_SECRET or len(JWT_SECRET.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=503,
            detail="Layanan autentikasi belum dikonfigurasi dengan aman."
        )
    payload = f"trustwall-password-reset:{user_id}:{code}".encode("utf-8")
    return hmac.new(JWT_SECRET.encode("utf-8"), payload, "sha256").hexdigest()


def _reset_response():
    return {
        "success": True,
        "message": "Jika email terdaftar, kode verifikasi akan dikirim ke alamat tersebut."
    }


@router.post("/register", status_code=201)
def register(data: RegisterRequest, request: Request):
    username = data.username.strip()
    email = _normalise_email(data.email)

    if not USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(
            status_code=422,
            detail="Username hanya boleh berisi huruf, angka, dan underscore."
        )

    if data.password != data.password_confirmation:
        raise HTTPException(status_code=422, detail="Konfirmasi password tidak cocok.")

    enforce_rate_limit(
        request,
        action="register",
        identity=email,
        ip_limit=REGISTER_IP_LIMIT,
        identity_limit=REGISTER_IDENTITY_LIMIT,
        window_seconds=REGISTER_WINDOW_SECONDS,
        block_seconds=REGISTER_BLOCK_SECONDS,
    )

    now = datetime.now(timezone.utc).isoformat()
    password_hash = hash_password(data.password)

    try:
        with get_connection() as conn:
            existing = conn.execute(
                """
                SELECT id FROM users
                WHERE username = ? COLLATE NOCASE
                   OR email = ? COLLATE NOCASE
                LIMIT 1
                """,
                (username, email),
            ).fetchone()

            if existing:
                raise HTTPException(
                    status_code=409,
                    detail="Username atau email sudah digunakan."
                )

            cursor = conn.execute(
                """
                INSERT INTO users (
                    username, email, password_hash, role,
                    is_active, token_version, created_at, updated_at
                )
                VALUES (?, ?, ?, 'viewer', 1, 0, ?, ?)
                """,
                (username, email, password_hash, now, now),
            )
            record_audit_event(
                conn,
                action="auth.registered",
                resource_type="user",
                resource_id=cursor.lastrowid,
                actor_user_id=cursor.lastrowid,
                actor_username=username,
                details={"role": "viewer", "registration": "public"},
                request=request,
            )
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Username atau email sudah digunakan."
        )

    return {
        "success": True,
        "message": "Akun berhasil dibuat. Silakan masuk menggunakan akun baru."
    }


@router.post("/login")
def login(data: LoginRequest, request: Request, response: Response):
    identity = data.username.strip().casefold()

    enforce_rate_limit(
        request,
        action="login",
        identity=identity,
        ip_limit=LOGIN_IP_LIMIT,
        identity_limit=LOGIN_IDENTITY_LIMIT,
        window_seconds=LOGIN_WINDOW_SECONDS,
        block_seconds=LOGIN_BLOCK_SECONDS,
    )

    with get_connection() as conn:
        user = conn.execute(
            """
            SELECT *
            FROM users
            WHERE username = ? COLLATE NOCASE
               OR email = ? COLLATE NOCASE
            LIMIT 1
            """,
            (identity, identity),
        ).fetchone()

    stored_password_hash = (
        user["password_hash"] if user is not None else DUMMY_PASSWORD_HASH
    )
    password_valid = verify_password(data.password, stored_password_hash)

    if user is None or user["is_active"] != 1 or not password_valid:
        write_audit_event(
            action="auth.login_failed",
            resource_type="account_reference",
            resource_id=hash_audit_reference(identity),
            details={"reason": "invalid_credentials"},
            request=request,
        )
        raise HTTPException(
            status_code=401,
            detail="Username/email atau password tidak valid."
        )

    access_token = create_access_token(user)
    write_audit_event(
        action="auth.login_succeeded",
        resource_type="session",
        actor_user_id=user["id"],
        actor_username=user["username"],
        details={"role": user["role"]},
        request=request,
    )
    clear_identity_rate_limit("login", identity)

    if AUTH_COOKIE_ENABLED:
        response.set_cookie(
            key=AUTH_COOKIE_NAME,
            value=access_token,
            max_age=ACCESS_TOKEN_MINUTES * 60,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
        )

    result = {
        "success": True,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_MINUTES * 60,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"]
        }
    }
    # Keep the legacy token response for local development and API tooling.
    # Production browsers receive the token only through the HttpOnly cookie.
    if not AUTH_COOKIE_ENABLED:
        result["access_token"] = access_token
    return result


@router.post("/password-reset/request")
def request_password_reset(data: PasswordResetRequest, request: Request):
    email = _normalise_email(data.email)

    # Keep the response independent of whether an account exists.
    if not email_service_configured():
        raise HTTPException(
            status_code=503,
            detail="Layanan email belum dikonfigurasi oleh administrator."
        )
    if not JWT_SECRET or len(JWT_SECRET.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=503,
            detail="Layanan autentikasi belum dikonfigurasi dengan aman."
        )

    enforce_rate_limit(
        request,
        action="password-reset-request",
        identity=email,
        ip_limit=PASSWORD_RESET_IP_LIMIT,
        identity_limit=PASSWORD_RESET_IDENTITY_LIMIT,
        window_seconds=PASSWORD_RESET_WINDOW_SECONDS,
        block_seconds=PASSWORD_RESET_BLOCK_SECONDS,
    )

    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()
    cutoff = (now_dt - timedelta(hours=1)).isoformat()

    with get_connection() as conn:
        user = conn.execute(
            """
            SELECT id, username, email
            FROM users
            WHERE email = ? COLLATE NOCASE AND is_active = 1
            LIMIT 1
            """,
            (email,),
        ).fetchone()

        if user is None:
            record_audit_event(
                conn,
                action="auth.password_reset_requested",
                resource_type="account_reference",
                resource_id=hash_audit_reference(email),
                details={"request_received": True},
                request=request,
            )
            conn.commit()
            return _reset_response()

        recent_count = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM password_reset_codes
            WHERE user_id = ? AND created_at >= ?
            """,
            (user["id"], cutoff),
        ).fetchone()["total"]

        latest = conn.execute(
            """
            SELECT created_at
            FROM password_reset_codes
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (user["id"],),
        ).fetchone()

        if recent_count >= 3:
            return _reset_response()

        if latest:
            latest_time = datetime.fromisoformat(latest["created_at"])
            if now_dt - latest_time < timedelta(seconds=60):
                return _reset_response()

        conn.execute(
            """
            UPDATE password_reset_codes
            SET used_at = ?
            WHERE user_id = ? AND used_at IS NULL
            """,
            (now, user["id"]),
        )
        conn.execute(
            """
            DELETE FROM password_reset_codes
            WHERE expires_at < ? OR created_at < ?
            """,
            (now, (now_dt - timedelta(days=1)).isoformat()),
        )

        code = f"{secrets.randbelow(1_000_000):06d}"
        expires_at = (now_dt + timedelta(minutes=10)).isoformat()
        cursor = conn.execute(
            """
            INSERT INTO password_reset_codes (
                user_id, code_hash, created_at, expires_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (user["id"], _reset_code_hash(user["id"], code), now, expires_at),
        )
        reset_id = cursor.lastrowid
        record_audit_event(
            conn,
            action="auth.password_reset_requested",
            resource_type="account_reference",
            resource_id=hash_audit_reference(email),
            details={"request_received": True},
            request=request,
        )
        conn.commit()

    try:
        send_password_reset_email(email, code)
    except Exception:
        with get_connection() as conn:
            conn.execute(
                "DELETE FROM password_reset_codes WHERE id = ?",
                (reset_id,),
            )
            conn.commit()
        raise HTTPException(
            status_code=503,
            detail="Email tidak dapat dikirim. Periksa konfigurasi Gmail pada server."
        )

    return _reset_response()


@router.post("/password-reset/confirm")
def confirm_password_reset(data: PasswordResetConfirmRequest, request: Request):
    email = _normalise_email(data.email)

    if data.password != data.password_confirmation:
        raise HTTPException(status_code=422, detail="Konfirmasi password tidak cocok.")

    enforce_rate_limit(
        request,
        action="password-reset-confirm",
        identity=email,
        ip_limit=PASSWORD_RESET_CONFIRM_IP_LIMIT,
        identity_limit=PASSWORD_RESET_CONFIRM_IDENTITY_LIMIT,
        window_seconds=PASSWORD_RESET_CONFIRM_WINDOW_SECONDS,
        block_seconds=PASSWORD_RESET_CONFIRM_BLOCK_SECONDS,
    )

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT
                users.id AS user_id,
                users.username AS username,
                password_reset_codes.id AS reset_id,
                password_reset_codes.code_hash,
                password_reset_codes.attempts
            FROM users
            JOIN password_reset_codes
                ON password_reset_codes.user_id = users.id
            WHERE users.email = ? COLLATE NOCASE
              AND users.is_active = 1
              AND password_reset_codes.used_at IS NULL
              AND password_reset_codes.expires_at > ?
            ORDER BY password_reset_codes.id DESC
            LIMIT 1
            """,
            (email, now),
        ).fetchone()

        if row is None or row["attempts"] >= 5:
            raise HTTPException(
                status_code=400,
                detail="Kode tidak valid atau sudah kedaluwarsa. Minta kode baru."
            )

        submitted_hash = _reset_code_hash(row["user_id"], data.code)
        if not hmac.compare_digest(submitted_hash, row["code_hash"]):
            next_attempt = row["attempts"] + 1
            conn.execute(
                """
                UPDATE password_reset_codes
                SET attempts = ?, used_at = CASE WHEN ? >= 5 THEN ? ELSE used_at END
                WHERE id = ?
                """,
                (next_attempt, next_attempt, now, row["reset_id"]),
            )
            conn.commit()
            raise HTTPException(
                status_code=400,
                detail="Kode verifikasi tidak sesuai."
            )

        conn.execute(
            """
            UPDATE users
            SET password_hash = ?,
                token_version = token_version + 1,
                updated_at = ?
            WHERE id = ?
            """,
            (hash_password(data.password), now, row["user_id"]),
        )
        conn.execute(
            """
            UPDATE password_reset_codes
            SET used_at = ?
            WHERE user_id = ? AND used_at IS NULL
            """,
            (now, row["user_id"]),
        )
        record_audit_event(
            conn,
            action="auth.password_changed",
            resource_type="user",
            resource_id=row["user_id"],
            actor_user_id=row["user_id"],
            actor_username=row["username"],
            details={"method": "email_verification", "sessions_invalidated": True},
            request=request,
        )
        conn.commit()

    return {
        "success": True,
        "message": "Password berhasil diubah. Silakan masuk kembali."
    }


@router.get("/me")
def get_profile(current_user: dict = Depends(get_current_user)):
    return {
        "success": True,
        "user": {
            "id": current_user["id"],
            "username": current_user["username"],
            "email": current_user.get("email"),
            "role": current_user["role"]
        }
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: dict = Depends(get_current_user),
):
    now = datetime.now(timezone.utc).isoformat()
    expires_at = datetime.fromtimestamp(
        current_user["token_exp"],
        timezone.utc
    ).isoformat()

    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO revoked_tokens (
                jti, user_id, revoked_at, expires_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                current_user["token_jti"],
                current_user["id"],
                now,
                expires_at
            ),
        )
        conn.execute(
            "DELETE FROM revoked_tokens WHERE expires_at <= ?",
            (now,),
        )
        record_audit_event(
            conn,
            action="auth.logout",
            resource_type="session",
            actor_user_id=current_user["id"],
            actor_username=current_user["username"],
            details={"token_revoked": True},
            request=request,
        )
        conn.commit()

    response.delete_cookie(
        key=AUTH_COOKIE_NAME,
        path="/",
        secure=AUTH_COOKIE_ENABLED,
        httponly=True,
        samesite="strict",
    )
    return {
        "success": True,
        "message": "Logout berhasil"
    }


# =========================================================
# ADMIN USER MANAGEMENT
# =========================================================

@router.get("/users")
def list_users(current_user: dict = Depends(require_roles("admin"))):
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, username, email, role, is_active, created_at, updated_at
            FROM users
            ORDER BY created_at DESC, id DESC
            """
        ).fetchall()

    return {"success": True, "items": [dict(row) for row in rows]}


@router.post("/users", status_code=201)
def admin_create_user(
    data: AdminUserCreateRequest,
    request: Request,
    current_user: dict = Depends(require_roles("admin")),
):
    username = data.username.strip()
    email = _normalise_email(data.email)

    if not USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(
            status_code=422,
            detail="Username hanya boleh berisi huruf, angka, dan underscore.",
        )

    now = datetime.now(timezone.utc).isoformat()
    try:
        with get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (
                    username, email, password_hash, role,
                    is_active, token_version, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, 1, 0, ?, ?)
                """,
                (username, email, hash_password(data.password), data.role, now, now),
            )
            record_audit_event(
                conn,
                action="admin.user_created",
                resource_type="user",
                resource_id=cursor.lastrowid,
                actor_user_id=current_user["id"],
                actor_username=current_user["username"],
                details={"role": data.role, "is_active": True},
                request=request,
            )
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Username atau email sudah digunakan.",
        )

    return {"success": True, "message": "Pengguna berhasil dibuat."}


@router.patch("/users/{user_id}")
def admin_update_user(
    user_id: int,
    data: AdminUserUpdateRequest,
    request: Request,
    current_user: dict = Depends(require_roles("admin")),
):
    if data.role is None and data.is_active is None:
        raise HTTPException(
            status_code=422,
            detail="Tidak ada perubahan yang dikirim.",
        )

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        target = conn.execute(
            "SELECT id, username, role, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

        if target is None:
            raise HTTPException(status_code=404, detail="Pengguna tidak ditemukan.")

        self_change = user_id == current_user["id"]
        next_role = data.role if data.role is not None else target["role"]
        next_active = int(data.is_active) if data.is_active is not None else target["is_active"]

        if self_change and (next_role != "admin" or next_active != 1):
            raise HTTPException(
                status_code=400,
                detail="Admin tidak dapat menurunkan role atau menonaktifkan akunnya sendiri.",
            )

        removes_active_admin = (
            target["role"] == "admin"
            and target["is_active"] == 1
            and (next_role != "admin" or next_active != 1)
        )
        if removes_active_admin:
            active_admins = conn.execute(
                "SELECT COUNT(*) AS total FROM users WHERE role = 'admin' AND is_active = 1"
            ).fetchone()["total"]
            if active_admins <= 1:
                raise HTTPException(
                    status_code=400,
                    detail="Sistem harus memiliki minimal satu Admin aktif.",
                )

        conn.execute(
            """
            UPDATE users
            SET role = ?, is_active = ?, token_version = token_version + 1,
                updated_at = ?
            WHERE id = ?
            """,
            (next_role, next_active, now, user_id),
        )
        record_audit_event(
            conn,
            action="admin.user_updated",
            resource_type="user",
            resource_id=user_id,
            actor_user_id=current_user["id"],
            actor_username=current_user["username"],
            details={
                "target_username": target["username"],
                "role_before": target["role"],
                "role_after": next_role,
                "active_before": bool(target["is_active"]),
                "active_after": bool(next_active),
            },
            request=request,
        )
        conn.commit()

    return {
        "success": True,
        "message": "Hak akses pengguna berhasil diperbarui. Sesi pengguna tersebut perlu login kembali.",
    }
