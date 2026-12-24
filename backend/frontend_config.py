"""Trusted frontend URL configuration."""

import os

from backend.cors_config import get_allowed_origins


def get_frontend_url():
    environment = os.getenv(
        "PHISHGUARD_ENV", "development"
    ).strip().lower()

    configured = os.getenv(
        "PHISHGUARD_FRONTEND_URL", ""
    ).strip().rstrip("/")

    if not configured:
        if environment == "production":
            raise RuntimeError(
                "Production frontend URL is required."
            )

        configured = "http://localhost:5173"

    if configured not in get_allowed_origins():
        raise RuntimeError(
            "Frontend URL is not an authorized origin."
        )

    return configured
