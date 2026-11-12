import httpx
import pytest

from backend.app.integrations.suricata.sender import (
    EventSendError,
    send_event_batch
)


# =========================================================
# TEST CONFIGURATION
# =========================================================

API_URL = "http://127.0.0.1:8000/api/v1/events/batch"

TOKEN = "test-token-123"

SAMPLE_BATCH = {
    "batch_id": "batch-sender-test-001",
    "sensor_id": "sensor-lab-001",
    "source_type": "LIVE",
    "events": [
        {
            "event_id": "evt-sender-test-001",
            "raw_event": {
                "event_type": "alert",
                "src_ip": "192.168.1.10"
            }
        }
    ]
}


# =========================================================
# TEST 1: SUCCESSFUL EVENT BATCH SENDING
# =========================================================

def test_send_event_batch_success(monkeypatch):

    def mock_post(url, **kwargs):

        assert url == API_URL

        assert kwargs["headers"]["Authorization"] == (
            f"Bearer {TOKEN}"
        )

        assert kwargs["json"] == SAMPLE_BATCH

        return httpx.Response(
            200,
            json={
                "success": True,
                "message": "Batch processing completed"
            }
        )

    monkeypatch.setattr(
        httpx,
        "post",
        mock_post
    )

    result = send_event_batch(
        SAMPLE_BATCH,
        API_URL,
        TOKEN
    )

    assert result["success"] is True
    assert result["status_code"] == 200


# =========================================================
# TEST 2: HTTP AUTHENTICATION ERROR
# =========================================================

def test_send_event_batch_http_error(monkeypatch):

    def mock_post(url, **kwargs):

        return httpx.Response(
            401,
            json={
                "detail": "Invalid authentication token"
            }
        )

    monkeypatch.setattr(
        httpx,
        "post",
        mock_post
    )

    with pytest.raises(EventSendError) as exc:

        send_event_batch(
            SAMPLE_BATCH,
            API_URL,
            TOKEN
        )

    assert exc.value.status_code == 401

    assert str(exc.value) == (
        "Invalid authentication token"
    )


# =========================================================
# TEST 3: NON-JSON HTTP ERROR RESPONSE
# =========================================================

def test_send_event_batch_non_json_error(monkeypatch):

    def mock_post(url, **kwargs):

        return httpx.Response(
            502,
            text="Bad Gateway"
        )

    monkeypatch.setattr(
        httpx,
        "post",
        mock_post
    )

    with pytest.raises(EventSendError) as exc:

        send_event_batch(
            SAMPLE_BATCH,
            API_URL,
            TOKEN
        )

    assert exc.value.status_code == 502

    assert str(exc.value) == (
        "API returned a non-JSON response"
    )


# =========================================================
# TEST 4: REQUEST TIMEOUT
# =========================================================

def test_send_event_batch_timeout(monkeypatch):

    def mock_post(url, **kwargs):

        raise httpx.TimeoutException(
            "Request timed out",
            request=httpx.Request(
                "POST",
                url
            )
        )

    monkeypatch.setattr(
        httpx,
        "post",
        mock_post
    )

    with pytest.raises(EventSendError) as exc:

        send_event_batch(
            SAMPLE_BATCH,
            API_URL,
            TOKEN
        )

    assert "timed out" in str(exc.value)


# =========================================================
# TEST 5: CONNECTION ERROR
# =========================================================

def test_send_event_batch_connection_error(monkeypatch):

    def mock_post(url, **kwargs):

        raise httpx.ConnectError(
            "Connection refused",
            request=httpx.Request(
                "POST",
                url
            )
        )

    monkeypatch.setattr(
        httpx,
        "post",
        mock_post
    )

    with pytest.raises(EventSendError) as exc:

        send_event_batch(
            SAMPLE_BATCH,
            API_URL,
            TOKEN
        )

    assert "Could not connect" in str(exc.value)


# =========================================================
# TEST 6: INVALID BATCH
# =========================================================

def test_send_event_batch_rejects_invalid_batch():

    with pytest.raises(ValueError):

        send_event_batch(
            [],
            API_URL,
            TOKEN
        )


# =========================================================
# TEST 7: INVALID API URL
# =========================================================

def test_send_event_batch_rejects_invalid_url():

    with pytest.raises(ValueError):

        send_event_batch(
            SAMPLE_BATCH,
            "invalid-url",
            TOKEN
        )


# =========================================================
# TEST 8: EMPTY AUTHENTICATION TOKEN
# =========================================================

def test_send_event_batch_rejects_empty_token():

    with pytest.raises(ValueError):

        send_event_batch(
            SAMPLE_BATCH,
            API_URL,
            ""
        )


# =========================================================
# TEST 9: INVALID TIMEOUT
# =========================================================

def test_send_event_batch_rejects_invalid_timeout():

    with pytest.raises(ValueError):

        send_event_batch(
            SAMPLE_BATCH,
            API_URL,
            TOKEN,
            timeout=0
        )
