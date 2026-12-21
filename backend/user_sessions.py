"""Secure user authentication and revocable sessions."""

import hashlib
import secrets
import time

from datetime import datetime, timezone

from backend.database import get_connection
from backend.user_database import (
    USER_DB_PATH,
    initialize_user_database,
)
from backend.user_manager import normalize_email
from backend.password_security import (
    hash_password,
    verify_password,
)


SESSION_TTL = 3600

DUMMY_HASH = hash_password(
    secrets.token_urlsafe(32) + "Aa1!"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS user_sessions (

    token_hash TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,

    created_at INTEGER NOT NULL,

    expires_at INTEGER NOT NULL,

    FOREIGN KEY (user_id)
        REFERENCES users(user_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user
ON user_sessions(user_id);

CREATE INDEX IF NOT EXISTS idx_sessions_expiry
ON user_sessions(expires_at);
"""


def initialize_session_database(db_path=None):

    path = db_path or USER_DB_PATH

    initialize_user_database(path)

    with get_connection(path) as connection:
        connection.executescript(SCHEMA)


def hash_session_token(token):

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def valid_token(token):

    return (
        isinstance(token, str)
        and 32 <= len(token) <= 128
        and token.isascii()
    )


def login_user(email, password, db_path=None):

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    try:
        email = normalize_email(email)
    except ValueError:
        email = ""

    with get_connection(path) as connection:

        user = connection.execute(
            """
            SELECT user_id, password_hash,
                   status, email_verified
            FROM users
            WHERE email = ?
            """,
            (email,),
        ).fetchone()

    stored_hash = (
        user["password_hash"]
        if user else DUMMY_HASH
    )

    password_valid = verify_password(
        password, stored_hash
    )

    if (
        not password_valid
        or user is None
        or user["status"] != "active"
        or user["email_verified"] != 1
    ):
        return None

    token = secrets.token_urlsafe(48)

    now = int(time.time())

    with get_connection(path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        current = connection.execute(
            """
            SELECT status, email_verified,
                   password_hash
            FROM users
            WHERE user_id = ?
            """,
            (user["user_id"],),
        ).fetchone()

        if (
            current is None
            or current["status"] != "active"
            or current["email_verified"] != 1
            or current["password_hash"]
                != user["password_hash"]
        ):
            return None

        connection.execute(
            """
            DELETE FROM user_sessions
            WHERE expires_at <= ?
               OR user_id = ?
            """,
            (now, user["user_id"]),
        )

        connection.execute(
            """
            INSERT INTO user_sessions (
                token_hash,
                user_id,
                created_at,
                expires_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                hash_session_token(token),
                user["user_id"],
                now,
                now + SESSION_TTL,
            ),
        )

        connection.execute(
            """
            UPDATE users
            SET last_login_at = ?
            WHERE user_id = ?
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                user["user_id"],
            ),
        )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": SESSION_TTL,
        "role": "user",
    }


def validate_session(token, db_path=None):

    if not valid_token(token):
        return None

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    with get_connection(path) as connection:

        user = connection.execute(
            """
            SELECT users.user_id,
                   users.full_name,
                   users.email,
                   users.role
            FROM user_sessions
            JOIN users
              ON users.user_id = user_sessions.user_id
            WHERE user_sessions.token_hash = ?
              AND user_sessions.expires_at > ?
              AND users.status = 'active'
              AND users.email_verified = 1
              AND users.role = 'user'
            """,
            (
                hash_session_token(token),
                int(time.time()),
            ),
        ).fetchone()

        return dict(user) if user else None


def revoke_session(token, db_path=None):

    if not valid_token(token):
        return False

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    with get_connection(path) as connection:

        result = connection.execute(
            """
            DELETE FROM user_sessions
            WHERE token_hash = ?
            """,
            (hash_session_token(token),),
        )

        return result.rowcount == 1


def revoke_all_sessions(user_id, db_path=None):

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    with get_connection(path) as connection:

        result = connection.execute(
            """
            DELETE FROM user_sessions
            WHERE user_id = ?
            """,
            (user_id,),
        )

        return result.rowcount
