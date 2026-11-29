
import hmac
import logging
import sqlite3

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status
)

from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials
)

from backend.app.core.config import (
    INGEST_TOKEN,
    MAX_BATCH_SIZE
)

from backend.app.schemas.events import EventBatchRequest

from backend.app.services.event_service import (
    BatchConflictError,
    process_batch
)


logger = logging.getLogger(__name__)






bearer_scheme = HTTPBearer(
    auto_error=False
)






router = APIRouter(
    prefix="/api/v1",
    tags=["Network Events"]
)






@router.post(
    "/events/batch",
    status_code=status.HTTP_200_OK
)
def receive_event_batch(
    batch: EventBatchRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    )
):


    if (
        not INGEST_TOKEN
        or INGEST_TOKEN == "CHANGE_ME_BEFORE_RUNNING"
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Event ingestion is not configured"
        )


    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"}
        )


    supplied_token = credentials.credentials


    if not hmac.compare_digest(
        supplied_token.encode("utf-8"),
        INGEST_TOKEN.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token",
            headers={"WWW-Authenticate": "Bearer"}
        )


    if len(batch.events) > MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Batch exceeds configured event limit"
        )


    try:

        result = process_batch(batch)

    except BatchConflictError as exc:

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc)
        )

    except ValueError as exc:

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc)
        )

    except sqlite3.Error:

        logger.exception(
            "Database error during event batch processing"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database temporarily unavailable"
        )


    return {
        "success": True,
        "message": "Batch processing completed",
        "batch_id": batch.batch_id,
        **result
    }
