from threading import BoundedSemaphore

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)

from fastapi.routing import APIRoute
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from pydantic import BaseModel, ConfigDict, Field

from backend.authorization import get_current_identity
from backend.password_change import change_user_password


class SafePasswordRoute(APIRoute):

    def get_route_handler(self):
        original_handler = super().get_route_handler()

        async def safe_handler(request: Request):
            try:
                return await original_handler(request)

            except RequestValidationError:
                return JSONResponse(
                    status_code=422,
                    content={
                        "detail": "Invalid password input."
                    },
                    headers={
                        "Cache-Control": "no-store"
                    },
                )

        return safe_handler


router = APIRouter(
    prefix="/api/auth",
    tags=["Password Security"],
    route_class=SafePasswordRoute,
)

PASSWORD_SLOTS = BoundedSemaphore(2)


class ChangePasswordRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    current_password: str = Field(
        min_length=1,
        max_length=128,
    )

    new_password: str = Field(
        min_length=15,
        max_length=128,
    )

    confirm_password: str = Field(
        min_length=15,
        max_length=128,
    )


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    identity=Depends(get_current_identity),
):

    if identity.get("role") != "user":
        raise HTTPException(
            status_code=403,
            detail="Registered user access required.",
        )

    if not PASSWORD_SLOTS.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="Please try again later.",
            headers={"Retry-After": "5"},
        )

    try:
        result = change_user_password(
            user_id=identity["user_id"],
            current_password=payload.current_password,
            new_password=payload.new_password,
            confirm_password=payload.confirm_password,
        )

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=(
                "Password change failed. "
                "Check your current password and requirements."
            ),
        ) from None

    finally:
        PASSWORD_SLOTS.release()

    return result
