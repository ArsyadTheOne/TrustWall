
import logging
import os
import sys
import time

from pathlib import Path

from backend.app.core.config import (
    INGEST_TOKEN,
    MAX_BATCH_SIZE
)

from backend.app.integrations.suricata.pipeline import (
    PipelineError,
    process_eve_file_once
)

from backend.app.integrations.suricata.sender import (
    EventSendError
)


# =========================================================
# LOGGING CONFIGURATION
# =========================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("trustwall.suricata")


# =========================================================
# ENVIRONMENT CONFIGURATION
# =========================================================

EVE_PATH = Path(
    os.getenv(
        "SURICATA_EVE_PATH",
        "/var/log/suricata/eve.json"
    )
)

CHECKPOINT_PATH = Path(
    os.getenv(
        "SURICATA_CHECKPOINT_PATH",
        "data/suricata-eve.checkpoint.json"
    )
)

SENSOR_ID = os.getenv(
    "TRUSTWALL_SENSOR_ID",
    "sensor-kali-001"
)

API_URL = os.getenv(
    "TRUSTWALL_API_URL",
    "http://127.0.0.1:8000/api/v1/events/batch"
)

POLL_INTERVAL = float(
    os.getenv(
        "SURICATA_POLL_INTERVAL",
        "2"
    )
)

REQUEST_TIMEOUT = float(
    os.getenv(
        "SURICATA_REQUEST_TIMEOUT",
        "10"
    )
)


# =========================================================
# CONFIGURATION VALIDATION
# =========================================================

def validate_configuration():

    if not INGEST_TOKEN or not INGEST_TOKEN.strip():
        raise ValueError(
            "TRUSTWALL_INGEST_TOKEN belum dikonfigurasi"
        )

    if not SENSOR_ID.strip():
        raise ValueError(
            "TRUSTWALL_SENSOR_ID wajib diisi"
        )

    if not API_URL.startswith(("http://", "https://")):
        raise ValueError(
            "TRUSTWALL_API_URL tidak valid"
        )

    if (
        not isinstance(MAX_BATCH_SIZE, int)
        or isinstance(MAX_BATCH_SIZE, bool)
        or MAX_BATCH_SIZE < 1
        or MAX_BATCH_SIZE > 100
    ):
        raise ValueError(
            "MAX_BATCH_SIZE harus berada antara 1 dan 100"
        )

    if POLL_INTERVAL <= 0:
        raise ValueError(
            "SURICATA_POLL_INTERVAL harus positif"
        )

    if REQUEST_TIMEOUT <= 0:
        raise ValueError(
            "SURICATA_REQUEST_TIMEOUT harus positif"
        )


# =========================================================
# RETRY POLICY
# =========================================================

def is_retryable_error(exc: EventSendError) -> bool:

    status_code = exc.status_code

    # Timeout dan connection error
    if status_code is None:
        return True

    # Rate limit dan server error
    return (
        status_code in (408, 429)
        or status_code >= 500
    )


# =========================================================
# MAIN RUNNER
# =========================================================

def run():

    try:
        validate_configuration()

    except ValueError as exc:

        logger.error(
            "Konfigurasi tidak valid: %s",
            exc
        )

        return 1

    source_path = EVE_PATH.expanduser().resolve()

    checkpoint_path = (
        CHECKPOINT_PATH.expanduser().resolve()
    )

    if not source_path.is_file():

        logger.error(
            "File Suricata EVE tidak ditemukan: %s",
            source_path
        )

        return 1

    logger.info("Trustwall Suricata Runner started")
    logger.info("Sensor ID: %s", SENSOR_ID)
    logger.info("EVE file: %s", source_path)
    logger.info("Checkpoint: %s", checkpoint_path)
    logger.info("Polling interval: %s seconds", POLL_INTERVAL)

    # Tidak menampilkan API token ke log.

    try:

        while True:

            try:

                result = process_eve_file_once(
                    file_path=source_path,
                    checkpoint_path=checkpoint_path,
                    sensor_id=SENSOR_ID,
                    api_url=API_URL,
                    token=INGEST_TOKEN,
                    max_events=MAX_BATCH_SIZE,
                    timeout=REQUEST_TIMEOUT
                )

                if result["status"] == "sent":

                    logger.info(
                        "Batch sent | batch_id=%s | "
                        "total=%s | accepted=%s | duplicate=%s",
                        result["batch_id"],
                        result["total"],
                        result["accepted"],
                        result["duplicate"]
                    )

                elif result["status"] == "advanced_empty_lines":

                    logger.debug(
                        "Checkpoint advanced over blank lines"
                    )

            except EventSendError as exc:

                if is_retryable_error(exc):

                    logger.warning(
                        "Pengiriman gagal sementara. "
                        "Akan mencoba kembali: %s",
                        exc
                    )

                else:

                    logger.error(
                        "Pengiriman ditolak secara permanen "
                        "(HTTP %s): %s",
                        exc.status_code,
                        exc
                    )

                    return 1

            except (PipelineError, ValueError, OSError) as exc:

                logger.error(
                    "Pipeline berhenti karena error: %s",
                    exc
                )

                return 1

            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:

        logger.info(
            "Trustwall Suricata Runner stopped by user"
        )

        return 0


# =========================================================
# APPLICATION ENTRY POINT
# =========================================================

if __name__ == "__main__":
    sys.exit(run())
