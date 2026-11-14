from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import uuid4

import jwt

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pwdlib import PasswordHash

from backend.app.core.config import (
    ACCESS_TOKEN_MINUTES,
    AUTH_COOKIE_ENABLED,
    AUTH_COOKIE_NAME,
    JWT_ALGORITHM,
    JWT_SECRET,
)
from backend.app.db.database import get_connection


password_hasher = PasswordHash.recommended()

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return password_hasher.verify(password, password_hash)
    except Exception:
        return False


def create_access_token(user) -> str:

    if not JWT_SECRET or len(JWT_SECRET.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=503,
            detail="JWT secret belum dikonfigurasi dengan aman"
        )

    now = datetime.now(timezone.utc)
    expires = now.timestamp() + ACCESS_TOKEN_MINUTES * 60

    try:
        token_version = int(user["token_version"] or 0)
    except (KeyError, IndexError):
        token_version = 0

    payload = {
        "sub": str(user["id"]),
        "username": user["username"],
        "role": user["role"],
        "ver": token_version,
        "jti": uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int(expires)
    }

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )


def _validate_cookie_request_origin(request: Request) -> None:
    """Require a same-origin HTTPS request for cookie-authenticated mutations."""
    origin = request.headers.get("origin")
    host = request.headers.get("host")
    parsed = urlsplit(origin or "")

    if (
        not origin
        or not host
        or parsed.scheme != "https"
        or parsed.netloc.casefold() != host.casefold()
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-origin request rejected",
        )


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    ),
):
    token = credentials.credentials if credentials is not None else None
    cookie_authenticated = False

    if not token and AUTH_COOKIE_ENABLED:
        token = request.cookies.get(AUTH_COOKIE_NAME)
        cookie_authenticated = bool(token)

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if cookie_authenticated and request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        _validate_cookie_request_origin(request)

    if not JWT_SECRET or len(JWT_SECRET.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is not configured"
        )

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={
                "require": ["sub", "exp", "iat", "jti"]
            }
        )

        user_id = int(payload["sub"])
        token_jti = payload["jti"]
        token_exp = payload["exp"]

        if not isinstance(token_jti, str) or not token_jti:
            raise ValueError("Invalid token identifier")

    except (
        jwt.InvalidTokenError,
        ValueError,
        TypeError,
        KeyError
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"}
        )

    with get_connection() as conn:
        revoked = conn.execute(
            "SELECT 1 FROM revoked_tokens WHERE jti = ?",
            (token_jti,),
        ).fetchone()

        if revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Access token has been revoked"
            )

        user = conn.execute(
            """
            SELECT id, username, email, role, is_active, token_version
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

    if user is None or user["is_active"] != 1:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User is unavailable"
        )

    if int(payload.get("ver", 0)) != int(user["token_version"] or 0):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired after account security changes"
        )

    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "token_jti": token_jti,
        "token_exp": token_exp
    }


def require_roles(*allowed_roles):

    def role_checker(
        current_user: dict = Depends(get_current_user)
    ):

        # Admin is a system administrator and inherits protected workspace access.
        if current_user["role"] != "admin" and current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource"
            )

        return current_user

    return role_checker
