"""Topic 8: Password storage, weak/breached password check, brute force & credential stuffing.

Naive:
  - Stores new passwords as unsalted MD5.
  - Accepts weak/breached passwords (like 'password123').
  - No rate limiting or lockout on login; reveals whether an email exists.
Secure:
  - Argon2id (salted, memory-hard).
  - Rejects common/breached passwords and passwords containing the email/name.
  - Per-IP and per-account rate limiting/lockout; generic login error message.
"""
import hashlib
from pathlib import Path

from ..passwords import hash_password as argon2_hash
from ..passwords import verify_password as argon2_verify
from . import ratelimit
from .audit import log_event
from .naive import is_naive

COMMON_FILE = Path(__file__).resolve().parent.parent / "data" / "common_passwords.txt"
_COMMON = frozenset(
    line.strip().lower()
    for line in COMMON_FILE.read_text(encoding="utf-8").splitlines()
    if line.strip()
)

ACCOUNT_MAX_FAILS = 5
ACCOUNT_LOCK_SECONDS = 5 * 60
IP_MAX_FAILS = 20
IP_WINDOW_SECONDS = 15 * 60


def store_password_hash(plain):
    """Hash a password for storage (unsalted MD5 in naive mode, Argon2id in secure)."""
    if is_naive("passwords"):
        return hashlib.md5(plain.encode("utf-8")).hexdigest()
    return argon2_hash(plain)


def check_password_hash(stored_hash, plain):
    """Verify a password against its stored hash."""
    if is_naive("passwords") and len(stored_hash) == 32:
        return hashlib.md5(plain.encode("utf-8")).hexdigest() == stored_hash
    return argon2_verify(stored_hash, plain)


def check_password_policy(plain, email="", full_name=""):
    """Return an error message if the password is weak/breached, else None."""
    if is_naive("passwords"):
        return None
    low = plain.lower()
    if low in _COMMON:
        return "This password is too common or appeared in a data breach. Choose a stronger one."
    local = email.split("@")[0].lower() if email and "@" in email else ""
    if local and len(local) >= 3 and local in low:
        return "Your password should not contain your email."
    if full_name and len(full_name.strip()) >= 3 and full_name.strip().lower() in low:
        return "Your password should not contain your name."
    return None


def check_login_allowed(ip, email):
    """Return (allowed, error_message, status_code)."""
    if is_naive("passwords"):
        return True, None, 200
    if ratelimit.is_locked(f"login_ip:{ip}") > 0:
        log_event("login_rate_limited_ip", ip=ip)
        return False, "Too many login attempts from your network. Please wait a few minutes.", 429
    wait = ratelimit.is_locked(f"login_acct:{email}")
    if wait > 0:
        log_event("login_locked_account", email=email)
        return False, "Too many failed attempts. Please wait a few minutes and try again.", 429
    return True, None, 200


def record_login_failure(ip, email):
    if is_naive("passwords"):
        return
    ratelimit.record_failure(f"login_ip:{ip}", IP_MAX_FAILS, IP_WINDOW_SECONDS, IP_WINDOW_SECONDS)
    if email:
        ratelimit.record_failure(f"login_acct:{email}", ACCOUNT_MAX_FAILS, ACCOUNT_LOCK_SECONDS, ACCOUNT_LOCK_SECONDS)


def clear_login_failures(ip, email):
    ratelimit.clear(f"login_acct:{email}")
    ratelimit.clear(f"login_ip:{ip}")
