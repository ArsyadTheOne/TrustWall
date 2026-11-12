
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from backend.app.db.database import (
    get_connection,
    init_db
)

from backend.app.api.routes import router
from backend.app.api.auth import router as auth_router
from backend.app.api.dashboard import router as dashboard_router


# Inisialisasi database saat aplikasi dimulai
@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


# Membuat aplikasi utama Trustwall
app = FastAPI(
    title="Trustwall API",
    description="AI-Powered Network Security Platform",
    version="0.1.0",
    lifespan=lifespan
)


# Menghubungkan Network Events API
app.include_router(router)
app.include_router(auth_router)
app.include_router(dashboard_router)


# Endpoint utama
@app.get("/")
def root():
    return {
        "application": "Trustwall",
        "version": "0.1.0",
        "status": "running"
    }


# Endpoint pemeriksaan kesehatan aplikasi
@app.get("/health")
def health_check():

    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()

        return {
            "status": "healthy",
            "database": "connected",
            "application": "Trustwall"
        }

    except Exception:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "unhealthy",
                "database": "unavailable"
            }
        )
