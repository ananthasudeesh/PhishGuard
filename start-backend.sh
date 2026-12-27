#!/usr/bin/env bash

set -euo pipefail
umask 077

export PHISHGUARD_ENV=production
export PYTHONPATH="$PWD/src:$PWD"

: "${PHISHGUARD_DATA_DIR:?Persistent storage required}"
: "${PHISHGUARD_ALLOWED_ORIGINS:?Allowed origins required}"
: "${PHISHGUARD_FRONTEND_URL:?Frontend URL required}"

export PHISHGUARD_ACCESS_MODE=authenticated
export PHISHGUARD_AUTH_ENABLED=true
export PHISHGUARD_PUBLIC_REGISTRATION=false
export PHISHGUARD_ENABLE_INTEL=false

python - <<'PY'
from backend.storage_config import DATA_DIR
from backend.cors_config import get_allowed_origins
from backend.frontend_config import get_frontend_url

get_allowed_origins()
get_frontend_url()

print("Production configuration validated.")
import os
import importlib.util
from importlib.metadata import version

print("[Security] Runtime UID:", os.getuid())
print("[Security] Runtime GID:", os.getgid())
print("[Security] Pip removed:", importlib.util.find_spec("pip") is None)
print("[Security] Setuptools version:", version("setuptools"))
PY

exec python -m uvicorn backend.main:app \
    --host 0.0.0.0 \
    --port "${PORT:-8000}" \
    --workers 1 \
    --no-proxy-headers
