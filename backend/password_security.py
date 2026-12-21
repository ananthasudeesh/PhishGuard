import re
import string

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError,
)

hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def validate_password(password: str) -> None:
    if not isinstance(password, str):
        raise ValueError("Invalid password.")

    if not 15 <= len(password) <= 128:
        raise ValueError(
            "Password must contain 15 to 128 characters."
        )

    if not re.search(r"[A-Z]", password):
        raise ValueError("Uppercase letter required.")

    if not re.search(r"[a-z]", password):
        raise ValueError("Lowercase letter required.")

    if not re.search(r"[0-9]", password):
        raise ValueError("Number required.")

    if not any(c in string.punctuation for c in password):
        raise ValueError("Special character required.")


def hash_password(password: str) -> str:
    validate_password(password)
    return hasher.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    if not isinstance(password, str):
        return False

    if len(password) > 128:
        return False

    if not isinstance(hashed_password, str):
        return False

    try:
        return hasher.verify(hashed_password, password)
    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
    ):
        return False
