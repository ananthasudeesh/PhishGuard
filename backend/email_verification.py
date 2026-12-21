"""Secure email verification and account activation."""

import hashlib
import secrets
import time

from datetime import datetime, timezone

from backend.database import get_connection
from backend.user_database import (
    USER_DB_PATH,
    initialize_user_database,
)


TOKEN_TTL = 900

SCHEMA = """
CREATE TABLE IF NOT EXISTS email_verification_tokens (

    user_id TEXT PRIMARY KEY,

    token_hash TEXT NOT NULL UNIQUE,

    expires_at INTEGER NOT NULL,

    created_at INTEGER NOT NULL,

    FOREIGN KEY (user_id)
        REFERENCES users(user_id)
        ON DELETE CASCADE
);
"""


def initialize_verification_database(db_path=None):

    path = db_path or USER_DB_PATH

    initialize_user_database(path)

    with get_connection(path) as connection:
        connection.executescript(SCHEMA)


def hash_token(token):

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_verification_token(user_id, db_path=None):

    path = db_path or USER_DB_PATH

    initialize_verification_database(path)

    token = secrets.token_urlsafe(32)

    now = int(time.time())

    with get_connection(path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT status, email_verified
            FROM users
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

        if (
            user is None
            or user["status"] != "pending"
            or user["email_verified"] != 0
        ):
            raise ValueError(
                "Account is not eligible for verification."
            )

        connection.execute(
            """
            INSERT INTO email_verification_tokens (
                user_id,
                token_hash,
                expires_at,
                created_at
            )
            VALUES (?, ?, ?, ?)

            ON CONFLICT(user_id) DO UPDATE SET
                token_hash = excluded.token_hash,
                expires_at = excluded.expires_at,
                created_at = excluded.created_at
            """,
            (
                user_id,
                hash_token(token),
                now + TOKEN_TTL,
                now,
            ),
        )

    return token


def verify_email_token(token, db_path=None):

    if (
        not isinstance(token, str)
        or not 32 <= len(token) <= 128
    ):
        return False

    path = db_path or USER_DB_PATH

    initialize_verification_database(path)

    now = int(time.time())

    with get_connection(path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        record = connection.execute(
            """
            SELECT user_id, expires_at
            FROM email_verification_tokens
            WHERE token_hash = ?
            """,
            (hash_token(token),),
        ).fetchone()

        if record is None:
            return False

        if record["expires_at"] <= now:

            connection.execute(
                """
                DELETE FROM email_verification_tokens
                WHERE user_id = ?
                """,
                (record["user_id"],),
            )

            return False

        updated_at = datetime.now(
            timezone.utc
        ).isoformat()

        result = connection.execute(
            """
            UPDATE users
            SET email_verified = 1,
                status = 'active',
                updated_at = ?
            WHERE user_id = ?
              AND status = 'pending'
              AND email_verified = 0
            """,
            (
                updated_at,
                record["user_id"],
            ),
        )

        connection.execute(
            """
            DELETE FROM email_verification_tokens
            WHERE user_id = ?
            """,
            (record["user_id"],),
        )

        return result.rowcount == 1
