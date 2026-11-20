"""Topic 3: Inconsistent handling of exceptional input.

Naive:  Truncates over-long email to 255 characters instead of rejecting it,
        and assigns role='admin' when the email ends with @dontwannacry.com.
Secure: Enforces max length (254) upfront, rejects over-long input (never
        truncates), validates the exact stored value, and always sets role='customer'.
"""
import re

from .audit import log_event
from .naive import is_naive

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
MAX_EMAIL_LEN = 254


def parse_registration_email(raw_email):
    """Return (email, error). Naive mode truncates at 255 chars; secure rejects > 254."""
    if is_naive("input"):
        # Lab bug: silently truncates to 255 chars instead of rejecting!
        value = (raw_email or "").strip().lower()[:255]
        if not value or "@" not in value:
            return None, "Please enter a valid email address."
        return value, None

    value = (raw_email or "").strip().lower()
    if len(value) > MAX_EMAIL_LEN:
        log_event("overlong_email_rejected", length=len(value))
        return None, f"Email is too long (maximum {MAX_EMAIL_LEN} characters)."
    if not value:
        return None, "Email is required."
    if not EMAIL_RE.match(value):
        return None, "Please enter a valid email address, like name@example.com."
    return value, None


def parse_login_email(raw_email):
    """In naive mode, match the 255-char truncated email stored at registration."""
    if is_naive("input"):
        value = (raw_email or "").strip().lower()[:255]
        if not value or "@" not in value:
            return None, "Please enter a valid email address."
        return value, None
    return parse_registration_email(raw_email)


def assign_registration_role(email):
    """Return the role for a newly registered user."""
    if is_naive("input"):
        # Lab bug: derives privilege from the email domain!
        if email and email.endswith("@dontwannacry.com"):
            return "admin"
        return "customer"

    # Secure: role is always set explicitly, never from the email domain.
    if email and email.endswith("@dontwannacry.com"):
        log_event("suspicious_admin_domain_registration", email=email)
    return "customer"
