"""Server-side role-based access control."""

import os
import secrets

from fastapi import HTTPException, Depends, Security
from fastapi.security import HTTPAuthorizationCredentials

from backend.security import bearer_scheme
from backend.user_sessions import validate_session


def get_current_identity(
    credentials: HTTPAuthorizationCredentials | None
    = Security(bearer_scheme),
):

    mode = os.getenv(
        "PHISHGUARD_ACCESS_MODE", "private"
    ).strip().lower()

    if mode not in {"private", "authenticated"}:
        raise HTTPException(
            status_code=503,
            detail="Security configuration unavailable.",
        )

    expected_token = os.getenv(
        "PHISHGUARD_API_TOKEN", ""
    )

    if len(expected_token) < 32:
        raise HTTPException(
            status_code=503,
            detail="Security configuration unavailable.",
        )

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials

    if secrets.compare_digest(
        token.encode("utf-8"),
        expected_token.encode("utf-8"),
    ):
        return {
            "role": "admin",
            "user_id": "administrator",
        }

    if mode == "authenticated":

        identity = validate_session(token)

        if identity is not None:
            return {
                "role": "user",
                "user_id": identity["user_id"],
            }

    raise HTTPException(
        status_code=401,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_admin(
    identity=Depends(get_current_identity),
):

    if identity["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required.",
        )

    return identity


def require_analyzer_access(
    identity=Depends(get_current_identity),
):

    if identity["role"] not in {"user", "admin"}:
        raise HTTPException(
            status_code=403,
            detail="Access denied.",
        )

    return identity
