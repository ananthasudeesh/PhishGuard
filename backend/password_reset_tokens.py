import hashlib
import secrets
import time

from backend.user_database import (
    USER_DB_PATH,
    initialize_user_database,
    get_connection,
)

from backend.user_manager import normalize_email


RESET_TOKEN_TTL = 900
RESET_COOLDOWN = 60


def initialize_reset_database(db_path=None):
    path = db_path or USER_DB_PATH

    initialize_user_database(path)

    with get_connection(path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                user_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                password_hash_snapshot TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id)
                    REFERENCES users(user_id)
                    ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS
                idx_password_reset_expiry
            ON password_reset_tokens(expires_at);
        """)

    return path


def hash_reset_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_reset_token(email, db_path=None):
    try:
        email = normalize_email(email)
    except ValueError:
        return None

    path = initialize_reset_database(db_path)

    now = int(time.time())

    token = secrets.token_urlsafe(32)

    with get_connection(path) as db:
        db.execute("BEGIN IMMEDIATE")

        db.execute(
            """
            DELETE FROM password_reset_tokens
            WHERE expires_at <= ?
            """,
            (now,),
        )

        user = db.execute(
            """
            SELECT user_id, email, password_hash
            FROM users
            WHERE email = ?
              AND role = 'user'
              AND status = 'active'
              AND email_verified = 1
            """,
            (email,),
        ).fetchone()

        if user is None:
            return None

        user_id, registered_email, password_hash = user

        existing = db.execute(
            """
            SELECT created_at
            FROM password_reset_tokens
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

        if existing and now - existing[0] < RESET_COOLDOWN:
            return None

        db.execute(
            """
            INSERT INTO password_reset_tokens (
                user_id,
                token_hash,
                password_hash_snapshot,
                created_at,
                expires_at
            )
            VALUES (?, ?, ?, ?, ?)

            ON CONFLICT(user_id) DO UPDATE SET
                token_hash = excluded.token_hash,
                password_hash_snapshot =
                    excluded.password_hash_snapshot,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at
            """,
            (
                user_id,
                hash_reset_token(token),
                password_hash,
                now,
                now + RESET_TOKEN_TTL,
            ),
        )

    return {
        "email": registered_email,
        "token": token,
    }
