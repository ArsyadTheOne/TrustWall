
from typing import Any, Literal

from pydantic import BaseModel, Field



class EventBatchRequest(BaseModel):


    batch_id: str = Field(
        min_length=1,
        max_length=128
    )


    sensor_id: str = Field(
        min_length=1,
        max_length=128
    )


    source_type: Literal["LIVE", "SAMPLE"]


    events: list[dict[str, Any]] = Field(
        min_length=1,
        max_length=100
    )


    model_config = {
        "extra": "forbid"
    }
