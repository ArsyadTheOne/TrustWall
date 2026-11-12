
import httpx

from typing import Any


# =========================================================
# EVENT SENDER ERROR
# =========================================================

class EventSendError(Exception):
    """
    Error khusus ketika pengiriman event gagal.
    """

    def __init__(
        self,
        message: str,
        status_code: int | None = None
    ):
        super().__init__(message)
        self.status_code = status_code


# =========================================================
# SEND EVENT BATCH
# =========================================================

def send_event_batch(
    batch: dict[str, Any],
    api_url: str,
    token: str,
    timeout: float = 10.0
) -> dict[str, Any]:
    """
    Mengirim Network Event Batch ke Trustwall API.

    Menggunakan Bearer Token untuk autentikasi.
    Tidak mencetak atau mengembalikan token.
    """

    # 1. Memvalidasi batch
    if not isinstance(batch, dict):
        raise ValueError(
            "Batch harus berupa dictionary"
        )

    # 2. Memvalidasi API URL
    if not isinstance(api_url, str) or not api_url.strip():
        raise ValueError(
            "API URL wajib diisi"
        )

    if not api_url.startswith(("http://", "https://")):
        raise ValueError(
            "API URL harus menggunakan HTTP atau HTTPS"
        )

    # 3. Memvalidasi token
    if not isinstance(token, str) or not token.strip():
        raise ValueError(
            "Bearer Token wajib diisi"
        )

    # 4. Memvalidasi timeout
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
    ):
        raise ValueError(
            "Timeout harus berupa angka positif"
        )

    # 5. Menyiapkan HTTP headers
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json"
    }

    # 6. Mengirim batch ke Trustwall API
    try:

        response = httpx.post(
            api_url,
            json=batch,
            headers=headers,
            timeout=timeout
        )

    except httpx.TimeoutException as exc:

        raise EventSendError(
            "Request to Trustwall API timed out"
        ) from exc

    except httpx.RequestError as exc:

        raise EventSendError(
            "Could not connect to Trustwall API"
        ) from exc

    # 7. Membaca response API
    try:
        response_data = response.json()

    except ValueError:
        response_data = {
            "detail": "API returned a non-JSON response"
        }

    # 8. Memeriksa status HTTP
    if not response.is_success:

        detail = (
            response_data.get("detail")
            if isinstance(response_data, dict)
            else None
        )

        if not isinstance(detail, str):
            detail = "Trustwall API rejected the request"

        raise EventSendError(
            detail,
            status_code=response.status_code
        )

    # 9. Mengembalikan hasil pengiriman
    return {
        "success": True,
        "status_code": response.status_code,
        "response": response_data
    }
