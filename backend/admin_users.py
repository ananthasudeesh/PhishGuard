"""Administrator-only user management services."""

from datetime import datetime, timezone

from backend.database import get_connection

from backend.user_database import USER_DB_PATH

from backend.user_sessions import (
    initialize_session_database,
)


def list_users(limit=100, offset=0, db_path=None):

    if not 1 <= limit <= 100 or offset < 0:
        raise ValueError("Invalid pagination.")

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    with get_connection(path) as connection:

        connection.execute("BEGIN")

        total = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        records = connection.execute(
            """
            SELECT
                user_id,
                full_name,
                email,
                role,
                age_verified,
                email_verified,
                status,
                created_at,
                updated_at,
                last_login_at
            FROM users
            ORDER BY created_at DESC, user_id DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "users": [dict(record) for record in records],
    }


def get_user_summary(db_path=None):

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    with get_connection(path) as connection:

        records = connection.execute(
            """
            SELECT status, COUNT(*) AS total
            FROM users
            GROUP BY status
            """
        ).fetchall()

    counts = {
        "active": 0,
        "pending": 0,
        "suspended": 0,
    }

    for record in records:
        counts[record["status"]] = record["total"]

    return {
        "total_users": sum(counts.values()),
        "active_users": counts["active"],
        "pending_users": counts["pending"],
        "suspended_users": counts["suspended"],
    }


def update_user_status(user_id, status, db_path=None):

    if status not in {"active", "suspended"}:
        raise ValueError("Invalid account status.")

    path = db_path or USER_DB_PATH

    initialize_session_database(path)

    now = datetime.now(timezone.utc).isoformat()

    with get_connection(path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT user_id, status, email_verified
            FROM users
            WHERE user_id = ?
              AND role = 'user'
            """,
            (user_id,),
        ).fetchone()

        if user is None:
            return None

        if (
            user["status"] == "pending"
            or user["email_verified"] != 1
        ):
            raise ValueError(
                "Unverified accounts cannot be activated "
                "or suspended through this service."
            )

        connection.execute(
            """
            UPDATE users
            SET status = ?, updated_at = ?
            WHERE user_id = ?
            """,
            (status, now, user_id),
        )

        # Revoke existing sessions in the same transaction.
        # Restoring an account never restores old sessions.

        connection.execute(
            """
            DELETE FROM user_sessions
            WHERE user_id = ?
            """,
            (user_id,),
        )

    return {
        "user_id": user_id,
        "status": status,
        "sessions_revoked": True,
    }
