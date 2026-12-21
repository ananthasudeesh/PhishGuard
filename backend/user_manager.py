"""PhishGuard user registration service."""

import sqlite3

from datetime import datetime, timezone
from uuid import uuid4

from email_validator import (
    validate_email,
    EmailNotValidError,
)

from backend.age_validation import verify_age_eligibility
from backend.password_security import hash_password
from backend.database import get_connection
from backend.user_database import (
    USER_DB_PATH,
    initialize_user_database,
)


TERMS_VERSION = "1.0"


def normalize_email(email: str):

    if not isinstance(email, str) or len(email) > 254:
        raise ValueError("Invalid email address.")

    try:
        result = validate_email(
            email.strip(),
            check_deliverability=False,
        )

        return result.normalized.casefold()

    except EmailNotValidError:
        raise ValueError("Invalid email address.")


def register_user(
    full_name: str,
    email: str,
    date_of_birth: str,
    password: str,
    confirm_password: str,
    accept_terms: bool,
    accept_responsible_use: bool,
    db_path=None,
):

    full_name = full_name.strip()

    if not 2 <= len(full_name) <= 100:
        raise ValueError("Invalid full name.")

    if any(ord(char) < 32 for char in full_name):
        raise ValueError("Invalid full name.")

    normalized_email = normalize_email(email)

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
        raise ValueError(
            "Required policies must be accepted."
        )

    password_hash = hash_password(password)

    path = db_path or USER_DB_PATH

    initialize_user_database(path)

    user_id = str(uuid4())

    now = datetime.now(timezone.utc).isoformat()

    try:
        with get_connection(path) as connection:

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
                    1, 0, 'pending',
                    ?, ?, ?, ?
                )
                """,
                (
                    user_id,
                    full_name,
                    normalized_email,
                    password_hash,
                    TERMS_VERSION,
                    now,
                    now,
                    now,
                ),
            )

    except sqlite3.IntegrityError:
        raise ValueError(
            "Account registration could not be completed."
        )

    return {
        "user_id": user_id,
        "role": "user",
        "status": "pending",
        "email_verified": False,
    }
