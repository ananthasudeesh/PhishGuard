import os
from urllib.parse import urlencode

from backend.email_service import send_email


def build_password_reset_url(token):
    if (
        not isinstance(token, str)
        or not 32 <= len(token) <= 128
        or not token.isascii()
    ):
        raise ValueError("Invalid recovery token.")

    base_url = os.getenv(
        "PHISHGUARD_FRONTEND_URL",
        "http://localhost:5173",
    ).rstrip("/")

    allowed_origins = {
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    }

    if base_url not in allowed_origins:
        raise ValueError("Untrusted frontend URL.")

    return (
        f"{base_url}/reset-password#"
        + urlencode({"token": token})
    )


def send_password_reset_email(email, token):
    reset_url = build_password_reset_url(token)

    subject = "PhishGuard | Secure Password Recovery"

    body = f"""Hello,

We received a request to reset your PhishGuard password.

Reset your password using the secure link below:

{reset_url}

This link expires in 15 minutes and can only be used once.

After resetting your password, all existing account
sessions will be signed out.

If you did not request a password reset, you can ignore
this email. Your existing password will remain unchanged.

Never share your password or recovery link with anyone.

Stay Secure,
PhishGuard Security Team
"""

    return send_email(email, subject, body)
