import os
from urllib.parse import urlsplit


LOCAL_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]


def get_allowed_origins():
    environment = os.getenv(
        "PHISHGUARD_ENV", "development"
    ).strip().lower()

    if environment not in {"development", "production"}:
        raise RuntimeError("Invalid deployment environment.")

    configured = os.getenv(
        "PHISHGUARD_ALLOWED_ORIGINS", ""
    ).strip()

    if not configured:
        if environment == "production":
            raise RuntimeError(
                "Production CORS origins must be configured."
            )
        return LOCAL_ORIGINS.copy()

    origins = []

    for value in configured.split(","):
        origin = value.strip().rstrip("/")
        parsed = urlsplit(origin)

        if (
            not parsed.hostname
            or parsed.scheme not in {"http", "https"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
            or "*" in origin
            or any(c.isspace() for c in origin)
        ):
            raise RuntimeError("Invalid CORS origin.")

        if environment == "production":
            if parsed.scheme != "https":
                raise RuntimeError(
                    "Production origins must use HTTPS."
                )

            if parsed.hostname in {
                "localhost", "127.0.0.1", "::1"
            }:
                raise RuntimeError(
                    "Local origins are not allowed in production."
                )

        if origin not in origins:
            origins.append(origin)

    return origins
