
import os
from pathlib import Path

from dotenv import load_dotenv


# Lokasi utama proyek Trustwall
PROJECT_ROOT = Path(__file__).resolve().parents[3]

# Membaca konfigurasi dari file .env
load_dotenv(PROJECT_ROOT / ".env")


# Lingkungan aplikasi
APP_ENV = os.getenv(
    "APP_ENV",
    "development"
).strip().lower()

# Explicit host and reverse-proxy trust boundaries. Forwarded client addresses
# are ignored unless the direct peer matches one of these trusted networks.
_allowed_hosts_default = "" if APP_ENV == "production" else "localhost,127.0.0.1,testserver"
TRUSTWALL_ALLOWED_HOSTS = tuple(
    value.strip()
    for value in os.getenv("TRUSTWALL_ALLOWED_HOSTS", _allowed_hosts_default).split(",")
    if value.strip()
)
TRUSTWALL_TRUSTED_PROXIES = tuple(
    value.strip()
    for value in os.getenv("TRUSTWALL_TRUSTED_PROXIES", "").split(",")
    if value.strip()
)

# Production browser sessions use a Secure, HttpOnly, SameSite=Strict cookie.
# Development keeps the existing Bearer-token flow for local tooling and tests.
AUTH_COOKIE_ENABLED = APP_ENV == "production"
AUTH_COOKIE_NAME = "trustwall_session"

FRONTEND_DIST_PATH = Path(
    os.getenv("TRUSTWALL_FRONTEND_DIST", str(PROJECT_ROOT / "dashboard" / "dist"))
).expanduser().resolve()


# Lokasi database SQLite
raw_db_path = Path(
    os.getenv(
        "TRUSTWALL_DB_PATH",
        "data/trustwall.db"
    )
)

DB_PATH = (
    raw_db_path
    if raw_db_path.is_absolute()
    else PROJECT_ROOT / raw_db_path
)


# Token autentikasi Network Event Collector
INGEST_TOKEN = os.getenv(
    "TRUSTWALL_INGEST_TOKEN",
    ""
)


# Batas maksimal event dalam satu batch
MAX_BATCH_SIZE = int(
    os.getenv(
        "TRUSTWALL_MAX_BATCH_SIZE",
        "100"
    )
)


# JWT AUTHENTICATION
JWT_SECRET = os.getenv(
    "TRUSTWALL_JWT_SECRET",
    ""
)

JWT_ALGORITHM = "HS256"

# Dedicated key for pseudonymized audit references. Falls back to the JWT
# secret so deployments do not need another secret before enabling audit logs.
TRUSTWALL_AUDIT_HASH_KEY = os.getenv(
    "TRUSTWALL_AUDIT_HASH_KEY",
    JWT_SECRET,
)

# Keyed hashing prevents low-entropy IP and identity bucket values from being
# recovered by offline dictionary attacks against the rate-limit table.
TRUSTWALL_RATE_LIMIT_HASH_KEY = os.getenv(
    "TRUSTWALL_RATE_LIMIT_HASH_KEY",
    TRUSTWALL_AUDIT_HASH_KEY,
)

ACCESS_TOKEN_MINUTES = int(
    os.getenv(
        "TRUSTWALL_ACCESS_TOKEN_MINUTES",
        "30"
    )
)

if ACCESS_TOKEN_MINUTES < 1:
    raise ValueError("JWT expiration harus minimal 1 menit")


# Optional local AI analysis service (Ollama-compatible HTTP API).
TRUSTWALL_AI_BASE_URL = os.getenv(
    "TRUSTWALL_AI_BASE_URL",
    ""
).rstrip("/")

TRUSTWALL_AI_MODEL = os.getenv(
    "TRUSTWALL_AI_MODEL",
    ""
)

TRUSTWALL_AI_TIMEOUT_SECONDS = max(5, min(90, int(os.getenv(
    "TRUSTWALL_AI_TIMEOUT_SECONDS",
    "90"
))))

# Event retention defaults to a reporting-only policy. No data is deleted
# automatically; an administrator must review the dry-run report first.
TRUSTWALL_EVENT_RETENTION_DAYS = int(
    os.getenv("TRUSTWALL_EVENT_RETENTION_DAYS", "365")
)
if not 30 <= TRUSTWALL_EVENT_RETENTION_DAYS <= 3650:
    raise ValueError("TRUSTWALL_EVENT_RETENTION_DAYS harus antara 30 dan 3650")

if APP_ENV == "production":
    if len(JWT_SECRET.encode("utf-8")) < 32:
        raise ValueError("TRUSTWALL_JWT_SECRET wajib minimal 32 byte pada production")
    if len(INGEST_TOKEN.encode("utf-8")) < 32 or INGEST_TOKEN == "CHANGE_ME_BEFORE_RUNNING":
        raise ValueError("TRUSTWALL_INGEST_TOKEN wajib berupa token acak minimal 32 byte pada production")
    if not TRUSTWALL_ALLOWED_HOSTS:
        raise ValueError("TRUSTWALL_ALLOWED_HOSTS wajib diisi pada production")

# SMTP configuration for account recovery emails.
TRUSTWALL_SMTP_HOST = os.getenv("TRUSTWALL_SMTP_HOST", "smtp.gmail.com")
TRUSTWALL_SMTP_PORT = int(os.getenv("TRUSTWALL_SMTP_PORT", "465"))
TRUSTWALL_SMTP_USERNAME = os.getenv("TRUSTWALL_SMTP_USERNAME", "").strip()
TRUSTWALL_SMTP_APP_PASSWORD = os.getenv("TRUSTWALL_SMTP_APP_PASSWORD", "").replace(" ", "")
TRUSTWALL_SMTP_FROM_EMAIL = (
    os.getenv("TRUSTWALL_SMTP_FROM_EMAIL", "").strip()
    or TRUSTWALL_SMTP_USERNAME
)
TRUSTWALL_SMTP_TIMEOUT_SECONDS = max(
    5, min(30, int(os.getenv("TRUSTWALL_SMTP_TIMEOUT_SECONDS", "15")))
)
