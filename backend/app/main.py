from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.api.auth import router as auth_router
from backend.app.api.commander import router as commander_router
from backend.app.api.dashboard import router as dashboard_router
from backend.app.api.operations import router as operations_router
from backend.app.api.routes import router
from backend.app.api.security_analytics import router as security_analytics_router
from backend.app.core.config import (
    APP_ENV,
    FRONTEND_DIST_PATH,
    TRUSTWALL_ALLOWED_HOSTS,
)
from backend.app.db.database import get_connection, init_db
from backend.app.db.demo_seed import seed_demo_data


PRODUCTION = APP_ENV == "production"
FRONTEND_INDEX = FRONTEND_DIST_PATH / "index.html"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if PRODUCTION and not FRONTEND_INDEX.is_file():
        raise RuntimeError(
            "Frontend production build tidak ditemukan. Jalankan npm run build di dashboard."
        )
    init_db()
    seed_demo_data()
    yield


app = FastAPI(
    title="TrustWall API",
    description="AI-Powered Network Security Platform",
    version="0.2.0",
    docs_url=None if PRODUCTION else "/docs",
    redoc_url=None if PRODUCTION else "/redoc",
    openapi_url=None if PRODUCTION else "/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=list(TRUSTWALL_ALLOWED_HOSTS),
)


@app.middleware("http")
async def apply_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

    if request.url.path.startswith("/api/") or request.url.path == "/health":
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    elif request.url.path.startswith("/assets/"):
        response.headers.setdefault(
            "Cache-Control",
            "public, max-age=31536000, immutable",
        )
    elif PRODUCTION:
        response.headers.setdefault("Cache-Control", "no-cache")

    return response


app.include_router(router)
app.include_router(auth_router)
app.include_router(commander_router)
app.include_router(dashboard_router)
app.include_router(security_analytics_router)
app.include_router(operations_router)


@app.get("/")
def root():
    if PRODUCTION:
        return FileResponse(FRONTEND_INDEX)
    return {
        "application": "Trustwall",
        "version": "0.2.0",
        "status": "running",
    }


@app.get("/health")
def health_check():
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
        return {
            "status": "healthy",
            "database": "connected",
            "application": "TrustWall",
        }
    except Exception:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "unhealthy",
                "database": "unavailable",
            },
        ) from None


if PRODUCTION:
    assets_directory = FRONTEND_DIST_PATH / "assets"
    if assets_directory.is_dir():
        app.mount(
            "/assets",
            StaticFiles(directory=str(assets_directory)),
            name="frontend-assets",
        )

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_frontend(full_path: str):
        reserved_prefixes = (
            "api/",
            "docs",
            "redoc",
            "openapi.json",
            "health",
        )
        if full_path.startswith(reserved_prefixes):
            raise HTTPException(status_code=404, detail="Not found")

        candidate = (FRONTEND_DIST_PATH / full_path).resolve()
        if (
            candidate.is_file()
            and candidate != FRONTEND_INDEX
            and FRONTEND_DIST_PATH in candidate.parents
        ):
            return FileResponse(candidate)

        return FileResponse(FRONTEND_INDEX)
