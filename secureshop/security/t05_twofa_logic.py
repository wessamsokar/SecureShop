"""Topic 5: 2FA broken logic.

Naive (Lab 3.1):
  - Stores the user's identity in a client cookie (`verify=<email>`).
  - Uses a 4-digit code with no rate limiting or lockout.
Secure:
  - Stores the pending user ID only in the server-side SQLite session.
  - Uses a 6-digit code (SHA-256 hashed in DB, 5-minute expiry).
  - Locks after 5 wrong attempts.
"""
import hashlib
import secrets

from .. import db
from ..mailer import send_email
from . import ratelimit
from .audit import log_event
from .naive import is_naive

CODE_TTL_SECONDS = 5 * 60
MAX_ATTEMPTS = 5
LOCK_SECONDS = 5 * 60


def _hash_code(code):
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def issue_code(user):
    """Generate and send a 2FA email code (4 digits in naive, 6 digits in secure)."""
    if is_naive("twofa"):
        code = f"{secrets.randbelow(10_000):04d}"
    else:
        code = f"{secrets.randbelow(1_000_000):06d}"

    db.execute(
        "INSERT INTO twofa_codes (user_id, code_hash, expires_ts, attempts) VALUES (?, ?, ?, 0) "
        "ON CONFLICT(user_id) DO UPDATE SET code_hash = excluded.code_hash, "
        "expires_ts = excluded.expires_ts, attempts = 0",
        (user["id"], _hash_code(code), db.now_ts() + CODE_TTL_SECONDS),
    )
    send_email(
        user["email"],
        "Your SecureShop login code",
        f"Your verification code is: {code}\nIt expires in 5 minutes.",
    )
    return code


def resolve_pending_user(session_pending_user, request_cookies):
    """Pick which user is being verified."""
    if is_naive("twofa"):
        # Lab 3.1 bug: trusts a client-controlled 'verify' cookie!
        email = request_cookies.get("verify", "").strip().lower()
        if email:
            return db.query_one("SELECT * FROM users WHERE email = ? AND is_active = 1", (email,))
        return session_pending_user
    return session_pending_user


def verify_code(user, submitted_code):
    """Return (ok, error_message)."""
    code = (submitted_code or "").strip()
    if is_naive("twofa"):
        row = db.query_one("SELECT * FROM twofa_codes WHERE user_id = ?", (user["id"],))
        if row and row["expires_ts"] > db.now_ts() and secrets.compare_digest(row["code_hash"], _hash_code(code)):
            db.execute("DELETE FROM twofa_codes WHERE user_id = ?", (user["id"],))
            return True, None
        return False, "Incorrect 2FA code."

    bucket = f"2fa:{user['id']}"
    wait = ratelimit.is_locked(bucket)
    if wait > 0:
        return False, f"Too many wrong codes. Please wait {wait} seconds and log in again."

    row = db.query_one("SELECT * FROM twofa_codes WHERE user_id = ?", (user["id"],))
    if row is None or row["expires_ts"] <= db.now_ts():
        return False, "Your code expired. Please log in again to get a new code."

    if secrets.compare_digest(row["code_hash"], _hash_code(code)):
        db.execute("DELETE FROM twofa_codes WHERE user_id = ?", (user["id"],))
        ratelimit.clear(bucket)
        return True, None

    attempts = row["attempts"] + 1
    if attempts >= MAX_ATTEMPTS:
        db.execute("DELETE FROM twofa_codes WHERE user_id = ?", (user["id"],))
        ratelimit.record_failure(bucket, 1, LOCK_SECONDS, LOCK_SECONDS)
        log_event("twofa_locked", user_id=user["id"])
        return False, "Too many wrong codes. Your 2FA is locked for 5 minutes."

    db.execute("UPDATE twofa_codes SET attempts = ? WHERE user_id = ?", (attempts, user["id"]))
    log_event("twofa_failed", user_id=user["id"], attempts=attempts)
    return False, f"Incorrect code ({MAX_ATTEMPTS - attempts} tries left)."
