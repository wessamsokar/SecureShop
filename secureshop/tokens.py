"""One-time tokens for email links (account confirmation, later recovery).

The raw token goes only into the email. The DB keeps its SHA-256 hash,
so a stolen database does not give working links.
"""
import hashlib
import secrets

from . import db


def _hash(raw):
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def create_email_token(user_id, purpose, ttl_seconds):
    raw = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO email_tokens (user_id, purpose, token_hash, expires_ts) VALUES (?, ?, ?, ?)",
        (user_id, purpose, _hash(raw), db.now_ts() + ttl_seconds),
    )
    return raw


def consume_email_token(raw, purpose):
    """Return the user id if the token is valid, then mark it used (single use)."""
    if not raw or len(raw) > 100:
        return None
    row = db.query_one(
        "SELECT * FROM email_tokens WHERE token_hash = ? AND purpose = ?",
        (_hash(raw), purpose),
    )
    if row is None or row["used_ts"] is not None or row["expires_ts"] <= db.now_ts():
        return None
    changed = db.execute(
        "UPDATE email_tokens SET used_ts = ? WHERE id = ? AND used_ts IS NULL",
        (db.now_ts(), row["id"]),
    ).rowcount
    return row["user_id"] if changed == 1 else None
