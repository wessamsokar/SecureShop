"""Server-side input checks shared by all forms.

Each function returns (value, error). error is None when the input is OK.
Over-long input is rejected, never cut.
"""
import re
from decimal import Decimal, InvalidOperation

MAX_LEN = {
    "email": 254,
    "full_name": 80,
    "password": 64,
    "address": 200,
    "phone": 20,
    "search": 100,
    "coupon": 32,
    "product_name": 100,
    "description": 2000,
    "category": 40,
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
PHONE_RE = re.compile(r"^[0-9 +()-]*$")
COUPON_RE = re.compile(r"^[A-Z0-9_-]+$")


def text(raw, field, required=True, label=None):
    """Trim spaces, check length and required."""
    label = label or field.replace("_", " ").capitalize()
    value = (raw or "").strip()
    if len(value) > MAX_LEN[field]:
        return None, f"{label} is too long (maximum {MAX_LEN[field]} characters)."
    if required and not value:
        return None, f"{label} is required."
    if any(ord(ch) < 32 and ch not in "\n\r\t" for ch in value):
        return None, f"{label} contains invalid characters."
    return value, None


def email(raw):
    value, err = text(raw, "email", label="Email")
    if err:
        return None, err
    value = value.lower()
    if not EMAIL_RE.match(value):
        return None, "Please enter a valid email address, like name@example.com."
    return value, None


def password(raw, field_label="Password"):
    value = raw or ""  # passwords are not trimmed
    if len(value) > MAX_LEN["password"]:
        return None, f"{field_label} is too long (maximum 64 characters)."
    if len(value) < 8:
        return None, f"{field_label} must have at least 8 characters."
    return value, None


def phone(raw):
    value, err = text(raw, "phone", required=False, label="Phone")
    if err:
        return None, err
    if not PHONE_RE.match(value):
        return None, "Phone may contain only digits, spaces and + ( ) -."
    return value, None


def coupon_code(raw):
    value, err = text(raw, "coupon", label="Coupon code")
    if err:
        return None, err
    value = value.upper()
    if not COUPON_RE.match(value):
        return None, "Coupon codes use only letters, numbers, - and _."
    return value, None


def int_in_range(raw, low, high, label):
    """Parse a whole number and check low <= n <= high."""
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None, f"{label} must be a whole number."
    if value < low or value > high:
        return None, f"{label} must be between {low} and {high}."
    return value, None


def money_to_cents(raw, label="Price", low=1, high=10_000_000, required=True):
    """'12.50' -> 1250. Decimal avoids float rounding problems."""
    raw = (raw or "").strip()
    if not raw:
        return (None, f"{label} is required.") if required else (None, None)
    if len(raw) > 12:
        return None, f"{label} is too long."
    try:
        amount = Decimal(raw)
    except InvalidOperation:
        return None, f"{label} must be a number like 12.50."
    if not amount.is_finite() or amount.as_tuple().exponent < -2:
        return None, f"{label} can have at most 2 decimal places."
    cents = int(amount * 100)
    if cents < low or cents > high:
        return None, f"{label} must be between {low / 100:.2f} and {high / 100:.2f}."
    return cents, None
