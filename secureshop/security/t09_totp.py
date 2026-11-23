"""Topic 9: TOTP (RFC 6238) with replay protection.

Naive:  Accepts the same 6-digit TOTP code multiple times in the same 30s window.
Secure: Atomically records the used time-step in users.totp_last_step so a code
        cannot be reused in the same (or earlier) window.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time

from .. import db
from .audit import log_event
from .naive import is_naive

STEP_SECONDS = 30
WINDOW_SKEW = 2  # allow +/- 2 time steps for clock drift and tab switching


def generate_secret():
    """Return a 160-bit Base32 TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_code(secret, for_time=None, step_offset=0):
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1."""
    key = base64.b32decode(secret.upper().strip(), casefold=True)
    counter = int((time.time() if for_time is None else for_time) // STEP_SECONDS) + step_offset
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp(user, submitted_code):
    """Return (ok, error_message)."""
    code = (submitted_code or "").strip()
    secret = user["totp_secret"]
    if not secret or len(code) != 6 or not code.isdigit():
        return False, "Please enter the 6-digit code from your authenticator app."

    now = time.time()
    current_step = int(now // STEP_SECONDS)
    matched_step = None
    for delta in range(-WINDOW_SKEW, WINDOW_SKEW + 1):
        expected = totp_code(secret, for_time=now, step_offset=delta)
        if secrets.compare_digest(expected, code):
            matched_step = current_step + delta
            break

    if matched_step is None:
        log_event("totp_failed", user_id=user["id"])
        return False, "That authenticator code is not correct."

    if is_naive("totp"):
        # Vulnerable: does not track used time-steps, allowing replay!
        return True, None

    # Secure: atomically accept only if matched_step > totp_last_step.
    changed = db.execute(
        "UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        (matched_step, user["id"], matched_step),
    ).rowcount
    if changed != 1:
        log_event("totp_replay_blocked", user_id=user["id"], step=matched_step)
        return False, "This code was already used. Wait for the next 30-second code."
    return True, None
