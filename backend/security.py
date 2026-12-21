"""PhishGuard API authentication utilities."""

import os
import secrets

from fastapi import HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.security import HTTPBearer


bearer_scheme = HTTPBearer(auto_error=False)


def authentication_enabled():
    return os.getenv(
        "PHISHGUARD_AUTH_ENABLED", "true"
    ).strip().lower() != "false"


def validate_security_configuration():

    if not authentication_enabled():
        return

    token = os.getenv("PHISHGUARD_API_TOKEN", "")

    if len(token) < 32:
        raise RuntimeError(
            "Authentication requires a securely generated API token."
        )


def require_authentication(
    credentials: HTTPAuthorizationCredentials | None
    = Security(bearer_scheme),
):

    if not authentication_enabled():
        return

    expected_token = os.getenv(
        "PHISHGUARD_API_TOKEN", ""
    )

    if len(expected_token) < 32:
        raise HTTPException(
            status_code=503,
            detail="Security configuration unavailable.",
        )

    if (
        credentials is None
        or not secrets.compare_digest(
            credentials.credentials.encode("utf-8"),
            expected_token.encode("utf-8"),
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
