"""Access control: who is logged in, and what they may do.

Roles (least privilege):
  customer        - shop only
  catalog_manager - manage products
  marketing       - manage coupons
  admin           - everything, including users and the audit log
"""
from functools import wraps
from urllib.parse import urlparse

from flask import abort, g, redirect, request, session, url_for

from .. import db
from .audit import log_event

ROLES = ("customer", "catalog_manager", "marketing", "admin")
STAFF_ROLES = ("catalog_manager", "marketing", "admin")


def load_current_user():
    """Runs before every request. Puts the logged-in user in g.user."""
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return
    user = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if user is None or not user["is_active"]:
        session.clear()  # deleted or blocked user: end the session
        session.rotate()
        return
    g.user = user


def safe_next(target):
    """Allow only local paths like /cart (stops open redirects to other sites)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    parts = urlparse(target)
    if parts.scheme or parts.netloc:
        return None
    return target


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """Allow only the listed roles. Others get 403 and the attempt is logged."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
            if g.user["role"] not in roles:
                log_event("access_denied", path=request.path, role=g.user["role"])
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def has_role(*roles):
    return g.get("user") is not None and g.user["role"] in roles
