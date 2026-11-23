"""Newsletter signup: sends the SIGNUP30 coupon by (fake) email."""
import sqlite3

from flask import Blueprint, flash, g, redirect, request, session, url_for

from .. import db, validation
from ..mailer import send_email
from ..security.audit import log_event
from ..security.authz import safe_next

bp = Blueprint("newsletter", __name__)

NEWSLETTER_COUPON = "SIGNUP30"


@bp.post("/newsletter")
def signup():
    back = safe_next(request.form.get("next")) or url_for("catalog.home")
    email, err = validation.email(request.form.get("email"))
    if err:
        flash({"title": "We couldn't sign you up", "text": err}, "error")
        return redirect(back)
    session["last_email"] = email
    try:
        db.execute("INSERT INTO newsletter (email, user_id, coupon_code) VALUES (?, ?, ?)",
                   (email, g.user["id"] if g.user else None, NEWSLETTER_COUPON))
    except sqlite3.IntegrityError:
        pass  # already subscribed: no second email, same message (no email enumeration)
    else:
        send_email(email, "Your SecureShop welcome coupon",
                   f"Thanks for joining our newsletter! Use the code {NEWSLETTER_COUPON} "
                   "at checkout to get 30% off.")
        log_event("newsletter_signup")
    flash({"title": "Thanks for signing up!",
           "text": "Check your inbox for your welcome coupon."}, "success")
    return redirect(back)
