"""Private Alpha access policy."""

import os


def get_access_policy():
    mode = os.getenv(
        "PHISHGUARD_ACCESS_MODE", "private"
    ).strip().lower()

    minimum_age = int(
        os.getenv("PHISHGUARD_MINIMUM_AGE", "20")
    )

    auth_enabled = os.getenv(
        "PHISHGUARD_AUTH_ENABLED", "true"
    ).strip().lower() == "true"

    registration_enabled = os.getenv(
        "PHISHGUARD_PUBLIC_REGISTRATION", "false"
    ).strip().lower() != "false"

    if mode != "private":
        raise RuntimeError(
            "Only Private Alpha mode is currently supported."
        )

    if not auth_enabled:
        raise RuntimeError(
            "Private Alpha requires authentication."
        )

    if minimum_age < 20:
        raise RuntimeError(
            "Minimum user age must be at least 20."
        )

    if registration_enabled:
        raise RuntimeError(
            "Public registration is not available."
        )

    return {
        "access_mode": mode,
        "minimum_age": minimum_age,
        "authentication_required": True,
        "public_registration": False,
        "admin_workspace_restricted": True,
    }
