"""Server-side age eligibility validation."""

from datetime import date, datetime, timezone
import os


def calculate_age(date_of_birth: str, today=None):

    today = today or datetime.now(timezone.utc).date()

    try:
        birth_date = date.fromisoformat(date_of_birth)

        if birth_date.isoformat() != date_of_birth:
            raise ValueError

    except (ValueError, TypeError):
        raise ValueError("Invalid date of birth.")

    if birth_date > today:
        raise ValueError("Invalid date of birth.")

    age = today.year - birth_date.year

    if (today.month, today.day) < (
        birth_date.month, birth_date.day
    ):
        age -= 1

    if age > 120:
        raise ValueError("Invalid date of birth.")

    return age


def verify_age_eligibility(date_of_birth: str, today=None):

    minimum_age = max(
        20,
        int(os.getenv("PHISHGUARD_MINIMUM_AGE", "20"))
    )

    age = calculate_age(date_of_birth, today)

    return age >= minimum_age
