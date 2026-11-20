"""Topic 10: Hardened account recovery.

Naive:
  - Reveals whether an email exists on /recover.
  - Predictable/unverified token and trusts a hidden 'email' field on the reset POST,
    allowing an attacker to reset any user's password by changing the form email.
  - Does not require identity proofing or invalidate existing sessions.
Secure:
  - Generic response on /recover (no user enumeration) + rate limit (3 requests / 15 min).
  - 256-bit random token stored only as SHA-256 hash, 15-minute expiry, single use.
  - Target user is bound strictly to the server-side token hash (never a form field).
  - Identity proofing required: full name match + TOTP code if TOTP is enabled.
  - Enforces password policy, invalidates all existing sessions, and logs the event.
"""
from .. import db
from ..mailer import send_email
from ..sessions import end_all_sessions_for_user
from ..tokens import consume_email_token, create_email_token
from . import ratelimit, t08_passwords, t09_totp
from .audit import log_event
from .naive import is_naive

RECOVERY_TTL_SECONDS = 15 * 60
MAX_RECOVER_REQUESTS = 3
RECOVER_WINDOW_SECONDS = 15 * 60


def check_request_rate(ip, email):
    if is_naive("recovery"):
        return True
    if ratelimit.is_locked(f"recover_ip:{ip}") > 0 or ratelimit.is_locked(f"recover_email:{email}") > 0:
        log_event("recovery_rate_limited", email=email)
        return False
    ratelimit.record_failure(f"recover_ip:{ip}", MAX_RECOVER_REQUESTS, RECOVER_WINDOW_SECONDS, RECOVER_WINDOW_SECONDS)
    ratelimit.record_failure(f"recover_email:{email}", MAX_RECOVER_REQUESTS, RECOVER_WINDOW_SECONDS, RECOVER_WINDOW_SECONDS)
    return True


def issue_recovery_token(user):
    return create_email_token(user["id"], "recover", RECOVERY_TTL_SECONDS)


def peek_token_user(raw_token):
    """Look up the user for a valid recovery token without consuming it yet (for GET)."""
    import hashlib
    if not raw_token or len(raw_token) > 100:
        return None
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    row = db.query_one(
        "SELECT * FROM email_tokens WHERE token_hash = ? AND purpose = 'recover'",
        (token_hash,),
    )
    if row is None or row["used_ts"] is not None or row["expires_ts"] <= db.now_ts():
        return None
    return db.query_one("SELECT * FROM users WHERE id = ? AND is_active = 1", (row["user_id"],))


def perform_reset(raw_token, form):
    """Validate token + identity proofing and reset password. Returns (ok, error_msg)."""
    new_pw = form.get("password", "")
    confirm_pw = form.get("password_confirm", "")
    if len(new_pw) < 8 or len(new_pw) > 64:
        return False, "Password must be between 8 and 64 characters."
    if new_pw != confirm_pw:
        return False, "The two passwords are not the same."

    if is_naive("recovery"):
        # Vulnerable: trusts the hidden 'email' field from the client form instead of the token!
        target_email = (form.get("email") or "").strip().lower()
        user = db.query_one("SELECT * FROM users WHERE email = ?", (target_email,))
        if user is None:
            user = peek_token_user(raw_token)
        if user is None:
            return False, "User not found."
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (t08_passwords.store_password_hash(new_pw), user["id"]),
        )
        return True, None

    user = peek_token_user(raw_token)
    if user is None:
        return False, "This recovery link is invalid, expired, or was already used."

    # Identity proofing 1: verify registered full name
    submitted_name = (form.get("full_name") or "").strip()
    if submitted_name.lower() != user["full_name"].strip().lower():
        log_event("recovery_proofing_failed", user_id=user["id"], reason="name_mismatch")
        return False, "Identity verification failed. Please check your full name and try again."

    # Identity proofing 2: if account has TOTP enrolled, require a valid TOTP code
    if user["totp_secret"]:
        ok, totp_err = t09_totp.verify_totp(user, form.get("totp_code", ""))
        if not ok:
            log_event("recovery_proofing_failed", user_id=user["id"], reason="totp_failed")
            return False, totp_err

    policy_err = t08_passwords.check_password_policy(new_pw, user["email"], user["full_name"])
    if policy_err:
        return False, policy_err

    # Consume single-use token atomically
    consumed_uid = consume_email_token(raw_token, "recover")
    if consumed_uid != user["id"]:
        return False, "This recovery link was already used."

    db.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (t08_passwords.store_password_hash(new_pw), user["id"]),
    )
    end_all_sessions_for_user(user["id"])
    log_event("password_recovered", user_id=user["id"])
    send_email(
        user["email"],
        "Your SecureShop password was changed",
        "Your password was just reset and all active sessions were signed out.",
    )
    return True, None
