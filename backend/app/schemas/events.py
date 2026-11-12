
from typing import Any, Literal

from pydantic import BaseModel, Field


# Format permintaan pengiriman Network Events
class EventBatchRequest(BaseModel):

    # Identitas unik batch
    batch_id: str = Field(
        min_length=1,
        max_length=128
    )

    # Identitas Network Sensor
    sensor_id: str = Field(
        min_length=1,
        max_length=128
    )

    # Membedakan event nyata dan simulasi
    source_type: Literal["LIVE", "SAMPLE"]

    # Daftar event dalam satu batch
    events: list[dict[str, Any]] = Field(
        min_length=1,
        max_length=100
    )

    # Menolak field tambahan yang tidak dikenal
    model_config = {
        "extra": "forbid"
    }
