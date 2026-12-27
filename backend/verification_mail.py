"""PhishGuard account verification emails."""

import os

from urllib.parse import urlencode

from backend.email_service import send_email


def build_verification_url(token):
    from backend.frontend_config import get_frontend_url
    from urllib.parse import urlencode

    if (
        not isinstance(token, str)
        or not 32 <= len(token) <= 128
        or not token.isascii()
    ):
        raise ValueError("Invalid email token.")

    base = get_frontend_url()

    return f"{base}/verify-email#{urlencode({'token': token})}"


def send_verification_email(recipient, token):

    verification_url = build_verification_url(token)

    subject = "PhishGuard | Verify Your Email Address"

    body = (
        "Welcome to PhishGuard!\n\n"
        "Please verify your email address to "
        "continue creating your account.\n\n"
        f"Verification link:\n{verification_url}\n\n"
        "This link expires in 15 minutes "
        "and can only be used once.\n\n"
        "If you did not request this account, "
        "you can ignore this email.\n\n"
        "Never share your verification link "
        "with anyone.\n\n"
        "PhishGuard Security Team\n"
        "Multi-Channel Phishing Investigation Platform"
    )

    return send_email(
        recipient=recipient,
        subject=subject,
        body=body,
    )
