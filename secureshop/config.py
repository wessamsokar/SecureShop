"""Read all settings from environment variables in one place."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"
LOG_DIR = BASE_DIR / "logs"


def _secret_key():
    """Use SECURESHOP_SECRET, or a random key saved in instance/ so it survives restarts."""
    env_key = os.environ.get("SECURESHOP_SECRET")
    if env_key:
        return env_key
    key_file = INSTANCE_DIR / "secret_key"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    key_file.write_text(key)
    return key


def load_config():
    """Return a dict that Flask loads into app.config."""
    INSTANCE_DIR.mkdir(exist_ok=True)
    LOG_DIR.mkdir(exist_ok=True)
    env = os.environ.get("SECURESHOP_ENV", "prod").strip().lower()
    return {
        "ENV_NAME": env,
        "DEV_MODE": env == "dev",              # enables /dev/* pages only
        "DB_PATH": os.environ.get("SECURESHOP_DB", str(INSTANCE_DIR / "secureshop.db")),
        "SECRET_KEY": _secret_key(),
        "NAIVE_RAW": os.environ.get("SECURESHOP_NAIVE", ""),
        # Session settings (used by sessions.py)
        "SESSION_COOKIE_NAME": "secureshop_session",
        "SESSION_IDLE_SECONDS": 2 * 60 * 60,   # 2 hours without activity
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": os.environ.get("SECURESHOP_HTTPS") == "1",
        # Shop rules
        "MAX_QTY_PER_LINE": 10,
        "MAX_CART_LINES": 20,
        "CONFIRM_TOKEN_SECONDS": 24 * 60 * 60,
        # Reject request bodies larger than 1 MB
        "MAX_CONTENT_LENGTH": 1 * 1024 * 1024,
    }
