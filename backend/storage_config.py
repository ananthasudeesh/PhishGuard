"""Environment-based persistent storage configuration."""

import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

environment = os.getenv(
    "PHISHGUARD_ENV", "development"
).strip().lower()

configured = os.getenv(
    "PHISHGUARD_DATA_DIR", ""
).strip()

if environment == "production" and not configured:
    raise RuntimeError(
        "Production persistent storage must be configured."
    )

if configured:
    path = Path(configured).expanduser()

    if not path.is_absolute():
        raise RuntimeError(
            "PHISHGUARD_DATA_DIR must be an absolute path."
        )

    DATA_DIR = path.resolve()
else:
    DATA_DIR = BASE_DIR / "data"

if environment == "production" and not DATA_DIR.is_dir():
    raise RuntimeError(
        "Production storage directory is unavailable."
    )
