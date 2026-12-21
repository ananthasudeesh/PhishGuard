from datetime import datetime, timezone

from backend.user_database import (
    USER_DB_PATH,
    get_connection,
)

from backend.user_sessions import (
    initialize_session_database,
)

from backend.password_security import (
    validate_password,
    hash_password,
    verify_password,
)


def change_user_password(
    user_id,
    current_password,
    new_password,
    confirm_password,
    db_path=None,
):
    path = db_path or USER_DB_PATH

    if new_password != confirm_password:
        raise ValueError("Passwords do not match.")

    validate_password(new_password)

    if current_password == new_password:
        raise ValueError(
            "New password must differ from current password."
        )

    initialize_session_database(path)

    with get_connection(path) as db:
        row = db.execute(
            """
            SELECT password_hash
            FROM users
            WHERE user_id = ?
              AND role = 'user'
              AND status = 'active'
              AND email_verified = 1
            """,
            (user_id,),
        ).fetchone()

    if row is None:
        raise ValueError("Password change failed.")

    old_hash = row[0]

    if not verify_password(current_password, old_hash):
        raise ValueError("Password change failed.")

    new_hash = hash_password(new_password)

    now = datetime.now(timezone.utc).isoformat()

    with get_connection(path) as db:
        db.execute("BEGIN IMMEDIATE")

        result = db.execute(
            """
            UPDATE users
            SET password_hash = ?,
                updated_at = ?
            WHERE user_id = ?
              AND password_hash = ?
              AND role = 'user'
              AND status = 'active'
              AND email_verified = 1
            """,
            (new_hash, now, user_id, old_hash),
        )

        if result.rowcount != 1:
            raise ValueError("Password change failed.")

        db.execute(
            """
            DELETE FROM user_sessions
            WHERE user_id = ?
            """,
            (user_id,),
        )

    return {
        "password_changed": True,
        "sessions_revoked": True,
    }
