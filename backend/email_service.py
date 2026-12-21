"""Secure Gmail SMTP delivery for PhishGuard."""

import os
import ssl
import smtplib

from email.message import EmailMessage
from email.utils import formataddr
from email_validator import validate_email, EmailNotValidError


def send_email(recipient, subject, body):

    enabled = os.getenv(
        "PHISHGUARD_EMAIL_ENABLED", "false"
    ).strip().lower() == "true"

    if not enabled:
        raise RuntimeError("Email delivery is disabled.")

    provider = os.getenv(
        "PHISHGUARD_EMAIL_PROVIDER", ""
    ).strip().lower()

    if provider != "gmail":
        raise RuntimeError("Invalid email provider.")

    host = os.getenv("PHISHGUARD_SMTP_HOST", "").strip()
    port = os.getenv("PHISHGUARD_SMTP_PORT", "").strip()

    if host != "smtp.gmail.com" or port != "587":
        raise RuntimeError("Invalid Gmail SMTP configuration.")

    username = os.getenv(
        "PHISHGUARD_SMTP_USERNAME", ""
    ).strip()

    password = os.getenv(
        "PHISHGUARD_SMTP_PASSWORD", ""
    ).replace(" ", "")

    sender = os.getenv(
        "PHISHGUARD_EMAIL_FROM", ""
    ).strip()

    sender_name = os.getenv(
        "PHISHGUARD_EMAIL_FROM_NAME",
        "PhishGuard Security",
    )

    if not username or len(password) != 16:
        raise RuntimeError("Missing Gmail SMTP credentials.")

    if sender.lower() != username.lower():
        raise RuntimeError("Invalid sender configuration.")

    try:
        recipient = validate_email(
            recipient,
            check_deliverability=False,
        ).normalized

        sender = validate_email(
            sender,
            check_deliverability=False,
        ).normalized

    except EmailNotValidError:
        raise ValueError("Invalid email address.") from None

    message = EmailMessage()
    message["From"] = formataddr((sender_name, sender))
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)

    try:
        with smtplib.SMTP(
            host, int(port), timeout=20
        ) as server:

            server.ehlo()

            server.starttls(
                context=ssl.create_default_context()
            )

            server.ehlo()
            server.login(username, password)

            refused = server.send_message(message)

            if refused:
                raise RuntimeError("Email recipient rejected.")

    except (smtplib.SMTPException, OSError):
        raise RuntimeError("Gmail email delivery failed.") from None

    return True
