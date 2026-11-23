"""Login as a list of steps.

Step 1 is always the password (routes/auth.py). After it, the user is only
"pending": the user id is kept in the server-side session, not in a cookie.
Extra steps (2FA, step-up MFA) register here in Stage 3 with register_step().
Only when every needed step is done does complete_login() log the user in.
"""
from flask import flash, redirect, session, url_for

from . import db
from .security.audit import log_event
from .security.authz import safe_next

PENDING_MAX_SECONDS = 10 * 60  # a half-finished login expires after 10 minutes

# Each step: {"name": str, "endpoint": str, "is_needed": function(user) -> bool}
_STEPS = []


def register_step(name, endpoint, is_needed):
    if any(s["name"] == name for s in _STEPS):
        return
    _STEPS.append({"name": name, "endpoint": endpoint, "is_needed": is_needed})


def begin_login(user, next_url=None, step_up_reasons=None):
    """Password was correct: start a pending login."""
    keep = _keep_shopping_data()
    session.clear()
    session.rotate()  # new session id
    session.update(keep)
    session["last_email"] = user["email"]
    session["pending_login"] = {
        "user_id": user["id"],
        "done": [],
        "started_ts": db.now_ts(),
        "next": safe_next(next_url),
        "step_up_reasons": list(step_up_reasons or []),
    }
    return continue_login()


def needs_step_up():
    pending = session.get("pending_login") or {}
    return bool(pending.get("step_up_reasons"))


def pending_user():
    """The user in the middle of logging in, or None if missing/expired."""
    pending = session.get("pending_login")
    if not pending or db.now_ts() - pending["started_ts"] > PENDING_MAX_SECONDS:
        session.pop("pending_login", None)
        return None
    return db.query_one("SELECT * FROM users WHERE id = ? AND is_active = 1", (pending["user_id"],))


def mark_step_done(name):
    pending = session["pending_login"]
    pending["done"].append(name)
    session["pending_login"] = pending  # tell the session it changed


def continue_login():
    """Go to the next needed step, or finish."""
    user = pending_user()
    if user is None:
        flash({"title": "Your login expired", "text": "Please enter your email and password again."}, "error")
        return redirect(url_for("auth.login"))
    done = session["pending_login"]["done"]
    for step in _STEPS:
        if step["name"] not in done and step["is_needed"](user):
            return redirect(url_for(step["endpoint"]))
    return complete_login(user)


def complete_login(user):
    next_url = session["pending_login"].get("next")
    keep = _keep_shopping_data()
    session.clear()
    session.rotate()  # new id again: the logged-in session is fresh
    session.update(keep)
    session["user_id"] = user["id"]
    from .services.cart import restore_user_cart
    restore_user_cart(user["id"])
    log_event("login_success", user_id=user["id"])
    flash({"title": f"Welcome back, {user['full_name']}!"}, "success")
    default_home = url_for("admin.dashboard") if user["role"] in ("admin", "catalog_manager", "marketing") else url_for("catalog.home")
    return redirect(next_url or default_home)


def logout():
    user_id = session.get("user_id")
    session.clear()
    session.rotate()
    if user_id:
        log_event("logout", user_id=user_id)


def _keep_shopping_data():
    """The cart and CSRF token survive login, while the session ID rotates."""
    return {k: session[k] for k in ("cart", "coupons", "csrf_token", "last_email") if k in session}
