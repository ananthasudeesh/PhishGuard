"""Protected administrator user management endpoints."""

from typing import Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)

from pydantic import BaseModel, ConfigDict

from backend.authorization import require_admin

from backend.admin_users import (
    list_users,
    get_user_summary,
    update_user_status,
)


router = APIRouter(
    prefix="/api/admin",
    tags=["Administrator User Management"],
    dependencies=[Depends(require_admin)],
)


class UserStatusRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    status: Literal["active", "suspended"]


@router.get("/users")
def users(
    limit: int = Query(100, ge=1, le=100),
    offset: int = Query(0, ge=0, le=1000000),
):

    return list_users(
        limit=limit,
        offset=offset,
    )


@router.get("/users/summary")
def user_summary():

    return get_user_summary()


@router.patch("/users/{user_id}/status")
def change_user_status(
    user_id: UUID,
    request: UserStatusRequest,
):

    try:

        result = update_user_status(
            str(user_id),
            request.status,
        )

    except ValueError:

        raise HTTPException(
            status_code=409,
            detail="Account status cannot be changed.",
        ) from None

    if result is None:

        raise HTTPException(
            status_code=404,
            detail="User account not found.",
        )

    return result
