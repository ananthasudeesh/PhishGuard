from backend.user_database import (
    USER_DB_PATH,
    initialize_user_database,
    get_connection,
)


def get_user_profile(user_id, db_path=None):
    path = db_path or USER_DB_PATH

    initialize_user_database(path)

    with get_connection(path) as db:
        row = db.execute(
            """
            SELECT
                user_id,
                full_name,
                email,
                role,
                status,
                email_verified,
                created_at,
                last_login_at
            FROM users
            WHERE user_id = ?
              AND role = 'user'
              AND status = 'active'
              AND email_verified = 1
            """,
            (user_id,),
        ).fetchone()

        if row is None:
            return None

        return {
            "user_id": row[0],
            "full_name": row[1],
            "email": row[2],
            "role": row[3],
            "status": row[4],
            "email_verified": bool(row[5]),
            "created_at": row[6],
            "last_login_at": row[7],
        }
