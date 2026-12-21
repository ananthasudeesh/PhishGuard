from fastapi import (
    APIRouter,
    HTTPException,
    status,
)

from pydantic import BaseModel, ConfigDict, Field

from backend.password_routes import (
    SafePasswordRoute,
    PASSWORD_SLOTS,
)

from backend.password_reset_tokens import (
    create_reset_token,
)

from backend.password_reset import (
    reset_user_password,
)

from backend.password_reset_mail import (
    send_password_reset_email,
)

from backend.auth_routes import require_user_mode


router = APIRouter(
    prefix="/api/auth",
    tags=["Password Recovery"],
    route_class=SafePasswordRoute,
)


class ForgotPasswordRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    email: str = Field(
        min_length=3,
        max_length=254,
    )


class ResetPasswordRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    token: str = Field(
        min_length=32,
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


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
)
def forgot_password(payload: ForgotPasswordRequest):

    require_user_mode()

    if not PASSWORD_SLOTS.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="Please try again later.",
            headers={"Retry-After": "5"},
        )

    try:
        recovery = create_reset_token(payload.email)

        if recovery is not None:
            try:
                send_password_reset_email(
                    recovery["email"],
                    recovery["token"],
                )
            except (ValueError, RuntimeError):
                pass

    finally:
        PASSWORD_SLOTS.release()

    return {
        "accepted": True,
        "message": (
            "If an eligible account exists, "
            "a recovery link will be sent."
        ),
    }


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest):

    require_user_mode()

    if not PASSWORD_SLOTS.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="Please try again later.",
            headers={"Retry-After": "5"},
        )

    try:
        return reset_user_password(
            token=payload.token,
            new_password=payload.new_password,
            confirm_password=payload.confirm_password,
        )

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=(
                "Password reset failed. Check your "
                "recovery link and password requirements."
            ),
        ) from None

    finally:
        PASSWORD_SLOTS.release()
