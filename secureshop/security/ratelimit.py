"""SQLite-backed rate limiting and lockouts (no external dependency)."""
from .. import db


def is_locked(bucket):
    """Return remaining lock seconds (> 0) if the bucket is currently locked, else 0."""
    now = db.now_ts()
    row = db.query_one("SELECT locked_until FROM rate_limits WHERE bucket = ?", (bucket,))
    if row and row["locked_until"] > now:
        return row["locked_until"] - now
    return 0


def record_failure(bucket, max_hits, window_seconds, lock_seconds):
    """Increment failure count; lock the bucket once max_hits is reached."""
    now = db.now_ts()
    row = db.query_one("SELECT hits, reset_ts, locked_until FROM rate_limits WHERE bucket = ?", (bucket,))
    if row is None or row["reset_ts"] <= now:
        hits = 1
        reset_ts = now + window_seconds
    else:
        hits = row["hits"] + 1
        reset_ts = row["reset_ts"]
    locked_until = now + lock_seconds if hits >= max_hits else (row["locked_until"] if row else 0)
    db.execute(
        "INSERT INTO rate_limits (bucket, hits, reset_ts, locked_until) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(bucket) DO UPDATE SET hits = excluded.hits, reset_ts = excluded.reset_ts, "
        "locked_until = excluded.locked_until",
        (bucket, hits, reset_ts, locked_until),
    )
    return hits >= max_hits


def clear(bucket):
    db.execute("DELETE FROM rate_limits WHERE bucket = ?", (bucket,))
