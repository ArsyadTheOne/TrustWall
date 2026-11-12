from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.app.core.auth import (
    verify_password,
    create_access_token,
    get_current_user
)

from backend.app.core.config import ACCESS_TOKEN_MINUTES
from backend.app.db.database import get_connection


router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Authentication"]
)


class LoginRequest(BaseModel):

    username: str = Field(
        min_length=3,
        max_length=64
    )

    password: str = Field(
        min_length=1,
        max_length=256
    )

    model_config = {
        "extra": "forbid"
    }


@router.post("/login")
def login(data: LoginRequest):

    username = data.username.strip()

    with get_connection() as conn:

        user = conn.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

    if (
        user is None
        or user["is_active"] != 1
        or not verify_password(
            data.password,
            user["password_hash"]
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Username atau password tidak valid"
        )

    access_token = create_access_token(user)

    return {
        "success": True,
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_MINUTES * 60,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"]
        }
    }


@router.get("/me")
def get_profile(
    current_user: dict = Depends(get_current_user)
):

    return {
        "success": True,
        "user": {
            "id": current_user["id"],
            "username": current_user["username"],
            "role": current_user["role"]
        }
    }


@router.post("/logout")
def logout(
    current_user: dict = Depends(get_current_user)
):

    now = datetime.now(timezone.utc).isoformat()

    expires_at = datetime.fromtimestamp(
        current_user["token_exp"],
        timezone.utc
    ).isoformat()

    with get_connection() as conn:

        conn.execute("""
            INSERT OR IGNORE INTO revoked_tokens (
                jti,
                user_id,
                revoked_at,
                expires_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            current_user["token_jti"],
            current_user["id"],
            now,
            expires_at
        ))

        conn.execute("""
            DELETE FROM revoked_tokens
            WHERE expires_at <= ?
        """, (now,))

        conn.commit()

    return {
        "success": True,
        "message": "Logout berhasil"
    }
