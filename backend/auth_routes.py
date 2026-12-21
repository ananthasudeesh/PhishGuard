"""PhishGuard user authentication endpoints."""

import os

from threading import BoundedSemaphore

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Security,
)

from fastapi.security import HTTPAuthorizationCredentials

from pydantic import BaseModel, Field, ConfigDict

from backend.security import bearer_scheme

from backend.authorization import get_current_identity

from backend.user_sessions import (
    login_user,
    revoke_session,
)




router = APIRouter(
    prefix="/api/auth",
    tags=["User Authentication"],
)

LOGIN_SLOTS = BoundedSemaphore(2)


class LoginRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    email: str = Field(
        min_length=3,
        max_length=254,
    )

    password: str = Field(
        min_length=1,
        max_length=128,
    )


class EmailVerificationRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    token: str = Field(
        min_length=32,
        max_length=128,
    )


def require_user_mode():

    mode = os.getenv(
        "PHISHGUARD_ACCESS_MODE", "private"
    ).strip().lower()

    if mode != "authenticated":
        raise HTTPException(
            status_code=403,
            detail="User access is currently unavailable.",
        )


@router.post("/login")
def user_login(
    request: LoginRequest,
    _=Depends(require_user_mode),
):

    if not LOGIN_SLOTS.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="Authentication is busy. Try again later.",
            headers={"Retry-After": "5"},
        )

    try:
        session = login_user(
            request.email,
            request.password,
        )
    finally:
        LOGIN_SLOTS.release()

    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials or unavailable account.",
        )

    return session


@router.get("/me")
def current_user(
    identity=Depends(get_current_identity),
):

    return {
        "authenticated": True,
        "role": identity["role"],
        "user_id": identity["user_id"],
    }


@router.post("/logout")
def user_logout(
    identity=Depends(get_current_identity),
    credentials: HTTPAuthorizationCredentials | None
    = Security(bearer_scheme),
):

    if identity["role"] == "user":
        revoke_session(credentials.credentials)

    return {
        "signed_out": True,
    }
