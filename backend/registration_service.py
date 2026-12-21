"""Secure email-first account creation."""

import time
import sqlite3

from datetime import datetime, timezone
from uuid import uuid4

from backend.database import get_connection
from backend.user_database import USER_DB_PATH
from backend.user_manager import TERMS_VERSION
from backend.age_validation import verify_age_eligibility
from backend.password_security import hash_password

from backend.registration_tokens import (
    initialize_registration_database,
    get_registration_email,
    hash_registration_token,
)


def complete_registration(
    token,
    full_name,
    date_of_birth,
    password,
    confirm_password,
    accept_terms,
    accept_responsible_use,
    db_path=None,
):

    path = db_path or USER_DB_PATH

    email = get_registration_email(token, path)

    if email is None:
        raise ValueError("Invalid or expired registration token.")

    full_name = full_name.strip()

    if not 2 <= len(full_name) <= 100:
        raise ValueError("Invalid full name.")

    if any(ord(char) < 32 for char in full_name):
        raise ValueError("Invalid full name.")

    if not verify_age_eligibility(date_of_birth):
        raise ValueError(
            "You do not meet the eligibility requirements."
        )

    if password != confirm_password:
        raise ValueError("Passwords do not match.")

    if (
        accept_terms is not True
        or accept_responsible_use is not True
    ):
        raise ValueError("Required policies must be accepted.")

    password_hash = hash_password(password)

    initialize_registration_database(path)

    user_id = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()

    try:

        with get_connection(path) as connection:

            connection.execute("BEGIN IMMEDIATE")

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

            if record is None or record["email"] != email:
                raise ValueError(
                    "Invalid or expired registration token."
                )

            connection.execute(
                """
                INSERT INTO users (
                    user_id,
                    full_name,
                    email,
                    password_hash,
                    role,
                    age_verified,
                    email_verified,
                    status,
                    terms_version,
                    terms_accepted_at,
                    created_at,
                    updated_at
                )
                VALUES (
                    ?, ?, ?, ?, 'user',
                    1, 1, 'active',
                    ?, ?, ?, ?
                )
                """,
                (
                    user_id,
                    full_name,
                    email,
                    password_hash,
                    TERMS_VERSION,
                    now,
                    now,
                    now,
                ),
            )

            connection.execute(
                """
                DELETE FROM registration_tokens
                WHERE email = ?
                """,
                (email,),
            )

    except sqlite3.IntegrityError:

        raise ValueError(
            "Account registration could not be completed."
        ) from None

    return {
        "user_id": user_id,
        "role": "user",
        "status": "active",
        "email_verified": True,
    }
