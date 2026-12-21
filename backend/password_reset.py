import time
from datetime import datetime, timezone

from backend.user_database import get_connection

from backend.user_sessions import (
    initialize_session_database,
)

from backend.password_reset_tokens import (
    initialize_reset_database,
    hash_reset_token,
)

from backend.password_security import (
    validate_password,
    hash_password,
    verify_password,
)


def reset_user_password(
    token,
    new_password,
    confirm_password,
    db_path=None,
):
    if (
        not isinstance(token, str)
        or not 32 <= len(token) <= 128
        or not token.isascii()
    ):
        raise ValueError("Invalid recovery link.")

    if new_password != confirm_password:
        raise ValueError("Passwords do not match.")

    validate_password(new_password)

    path = initialize_reset_database(db_path)

    initialize_session_database(path)

    token_hash = hash_reset_token(token)

    query = """
        SELECT u.user_id, u.password_hash
        FROM password_reset_tokens AS r
        JOIN users AS u
            ON u.user_id = r.user_id
        WHERE r.token_hash = ?
          AND r.expires_at > ?
          AND u.password_hash = r.password_hash_snapshot
          AND u.status = 'active'
          AND u.email_verified = 1
          AND u.role = 'user'
    """

    with get_connection(path) as db:
        user = db.execute(
            query,
            (token_hash, int(time.time())),
        ).fetchone()

    if user is None:
        raise ValueError("Invalid or expired recovery link.")

    user_id, old_hash = user

    if verify_password(new_password, old_hash):
        raise ValueError(
            "New password must differ from current password."
        )

    new_hash = hash_password(new_password)

    now = datetime.now(timezone.utc).isoformat()

    with get_connection(path) as db:
        db.execute("BEGIN IMMEDIATE")

        current = db.execute(
            query,
            (token_hash, int(time.time())),
        ).fetchone()

        if (
            current is None
            or current[0] != user_id
            or current[1] != old_hash
        ):
            raise ValueError(
                "Invalid or expired recovery link."
            )

        result = db.execute(
            """
            UPDATE users
            SET password_hash = ?,
                updated_at = ?
            WHERE user_id = ?
              AND password_hash = ?
            """,
            (new_hash, now, user_id, old_hash),
        )

        if result.rowcount != 1:
            raise ValueError("Password reset failed.")

        db.execute(
            """
            DELETE FROM password_reset_tokens
            WHERE user_id = ?
            """,
            (user_id,),
        )

        db.execute(
            """
            DELETE FROM user_sessions
            WHERE user_id = ?
            """,
            (user_id,),
        )

    return {
        "password_reset": True,
        "sessions_revoked": True,
    }
