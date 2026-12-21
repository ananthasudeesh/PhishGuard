"""Email-first registration tokens for PhishGuard."""

import secrets
import hashlib
import time

from backend.database import get_connection
from backend.user_database import (
    USER_DB_PATH,
    initialize_user_database,
)
from backend.user_manager import normalize_email


TOKEN_TTL = 900
RESEND_COOLDOWN = 60

SCHEMA = """
CREATE TABLE IF NOT EXISTS registration_tokens (
    email TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_registration_expiry
ON registration_tokens(expires_at);
"""


def initialize_registration_database(db_path=None):

    path = db_path or USER_DB_PATH

    initialize_user_database(path)

    with get_connection(path) as connection:
        connection.executescript(SCHEMA)


def hash_registration_token(token):

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_registration_token(email, db_path=None):

    email = normalize_email(email)

    path = db_path or USER_DB_PATH

    initialize_registration_database(path)

    now = int(time.time())
    token = secrets.token_urlsafe(32)

    with get_connection(path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            DELETE FROM registration_tokens
            WHERE expires_at <= ?
            """,
            (now,),
        )

        existing_user = connection.execute(
            "SELECT user_id FROM users WHERE email = ?",
            (email,),
        ).fetchone()

        if existing_user is not None:
            return None

        existing_token = connection.execute(
            """
            SELECT created_at
            FROM registration_tokens
            WHERE email = ?
            """,
            (email,),
        ).fetchone()

        if existing_token is not None:

            elapsed = now - existing_token["created_at"]

            if elapsed < RESEND_COOLDOWN:
                return None

        connection.execute(
            """
            INSERT INTO registration_tokens (
                email,
                token_hash,
                created_at,
                expires_at
            )
            VALUES (?, ?, ?, ?)

            ON CONFLICT(email) DO UPDATE SET
                token_hash = excluded.token_hash,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at
            """,
            (
                email,
                hash_registration_token(token),
                now,
                now + TOKEN_TTL,
            ),
        )

    return token


def get_registration_email(token, db_path=None):

    if not isinstance(token, str):
        return None

    if not 32 <= len(token) <= 128:
        return None

    if not token.isascii():
        return None

    path = db_path or USER_DB_PATH

    initialize_registration_database(path)

    with get_connection(path) as connection:

        record = connection.execute(
            """
            SELECT email
            FROM registration_tokens
            WHERE token_hash = ?
              AND expires_at > ?
            """,
            (
                hash_registration_token(token),
                int(time.time()),
            ),
        ).fetchone()

    return record["email"] if record else None
