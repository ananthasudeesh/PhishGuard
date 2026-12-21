"""Secure email-first registration API."""

import os

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)

from fastapi.routing import APIRoute
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
)

from backend.registration_tokens import (
    create_registration_token,
)

from backend.registration_service import (
    complete_registration,
)

from backend.verification_mail import (
    send_verification_email,
)

from backend.auth_routes import LOGIN_SLOTS


class SafeRegistrationRoute(APIRoute):

    def get_route_handler(self):

        original_handler = super().get_route_handler()

        async def safe_handler(request):

            try:
                return await original_handler(request)

            except RequestValidationError:

                return JSONResponse(
                    status_code=422,
                    content={
                        "detail": "Invalid registration input."
                    },
                    headers={
                        "Cache-Control": "no-store"
                    },
                )

        return safe_handler


router = APIRouter(
    prefix="/api/auth",
    tags=["User Registration"],
    route_class=SafeRegistrationRoute,
)


class RegistrationEmailRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    email: str = Field(
        min_length=3,
        max_length=254,
    )


class CompleteRegistrationRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    token: str = Field(
        min_length=32,
        max_length=128,
    )

    full_name: str = Field(
        min_length=2,
        max_length=100,
    )

    date_of_birth: str = Field(
        min_length=10,
        max_length=10,
    )

    password: str = Field(
        min_length=15,
        max_length=128,
    )

    confirm_password: str = Field(
        min_length=15,
        max_length=128,
    )

    accept_terms: StrictBool
    accept_responsible_use: StrictBool


def require_registration_enabled():

    mode = os.getenv(
        "PHISHGUARD_ACCESS_MODE",
        "private",
    ).strip().lower()

    enabled = os.getenv(
        "PHISHGUARD_PUBLIC_REGISTRATION",
        "false",
    ).strip().lower() == "true"

    if mode != "authenticated" or not enabled:

        raise HTTPException(
            status_code=403,
            detail="Registration is currently unavailable.",
        )


def request_verification(email):

    response = {
        "accepted": True,
        "message": (
            "If the address is eligible, "
            "a verification email will be sent."
        ),
    }

    try:

        token = create_registration_token(email)

        if token is not None:

            send_verification_email(
                email,
                token,
            )

    except (ValueError, RuntimeError):

        # Avoid exposing account existence,
        # verification tokens or provider errors.
        pass

    return response


@router.post("/register", status_code=202)
def register(
    request: RegistrationEmailRequest,
    _=Depends(require_registration_enabled),
):

    return request_verification(request.email)


@router.post("/resend", status_code=202)
def resend_verification(
    request: RegistrationEmailRequest,
    _=Depends(require_registration_enabled),
):

    return request_verification(request.email)


@router.post("/verify-email", status_code=201)
def verify_registration(
    request: CompleteRegistrationRequest,
    _=Depends(require_registration_enabled),
):

    if not LOGIN_SLOTS.acquire(blocking=False):

        raise HTTPException(
            status_code=429,
            detail="Authentication is busy. Try again later.",
            headers={"Retry-After": "5"},
        )

    try:

        complete_registration(
            **request.model_dump()
        )

    except ValueError:

        raise HTTPException(
            status_code=400,
            detail=(
                "Registration could not be completed. "
                "Check your details and verification link."
            ),
        ) from None

    finally:

        LOGIN_SLOTS.release()

    return {
        "registered": True,
        "email_verified": True,
        "message": "Account created successfully.",
    }
