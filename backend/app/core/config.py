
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
)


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

ACCESS_TOKEN_MINUTES = int(
    os.getenv(
        "TRUSTWALL_ACCESS_TOKEN_MINUTES",
        "30"
    )
)

if ACCESS_TOKEN_MINUTES < 1:
    raise ValueError("JWT expiration harus minimal 1 menit")
