"""Secure storage for registered PhishGuard users."""

from pathlib import Path
from backend.storage_config import DATA_DIR
from backend.database import get_connection


BASE_DIR = Path(__file__).resolve().parent.parent

USER_DB_PATH = (
    DATA_DIR / "users"
    / "phishguard_users.sqlite3"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (

    user_id TEXT PRIMARY KEY,

    full_name TEXT NOT NULL,

    email TEXT NOT NULL UNIQUE,

    password_hash TEXT NOT NULL,

    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role = 'user'),

    age_verified INTEGER NOT NULL
        CHECK (age_verified = 1),

    email_verified INTEGER NOT NULL DEFAULT 0
        CHECK (email_verified IN (0, 1)),

    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'active',
                'suspended'
            )
        ),

    terms_version TEXT NOT NULL,

    terms_accepted_at TEXT NOT NULL,

    created_at TEXT NOT NULL,

    updated_at TEXT NOT NULL,

    last_login_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_status
ON users(status);
"""


def initialize_user_database(db_path=None):

    path = Path(db_path or USER_DB_PATH)

    with get_connection(path) as connection:
        connection.executescript(SCHEMA)
