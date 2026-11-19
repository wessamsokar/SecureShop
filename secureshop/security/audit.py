"""Security event logging: to the audit_log table and to logs/security.log.

Never log passwords, codes or tokens.
"""
import json
import logging

from flask import g, has_request_context, request

from .. import db
from ..config import LOG_DIR

logger = logging.getLogger("secureshop.security")


def init_app(app):
    if not logger.handlers:
        handler = logging.FileHandler(LOG_DIR / "security.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)


def log_event(event, user_id=None, level=logging.INFO, **detail):
    """Example: log_event("login_failed", email="a@b.c")."""
    ip = request.remote_addr if has_request_context() else None
    if user_id is None and has_request_context() and g.get("user"):
        user_id = g.user["id"]
    detail_json = json.dumps(detail, sort_keys=True, default=str)  # JSON escapes new lines
    db.execute(
        "INSERT INTO audit_log (event, user_id, ip, detail) VALUES (?, ?, ?, ?)",
        (event, user_id, ip, detail_json),
    )
    logger.log(level, "event=%s user=%s ip=%s detail=%s", event, user_id, ip, detail_json)
