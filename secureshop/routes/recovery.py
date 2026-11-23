"""Account recovery routes (/recover and /recover/<token>)."""
from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from .. import db, validation
from ..mailer import send_email
from ..security import t10_recovery
from ..security.naive import is_naive

bp = Blueprint("recovery", __name__)


@bp.route("/recover", methods=["GET", "POST"])
def request_recovery():
    errors = {}
    email_val = ""
    if request.method == "POST":
        email_val = request.form.get("email", "")
        email, err = validation.email(email_val)
        if err:
            errors["email"] = err
        else:
            session["last_email"] = email
            ip = request.remote_addr or "unknown"
            if not t10_recovery.check_request_rate(ip, email):
                errors["form"] = "Too many recovery requests. Please wait 15 minutes."
                return render_template("auth/recover.html", errors=errors, email=email_val), 429

            user = db.query_one("SELECT * FROM users WHERE email = ? AND is_active = 1", (email,))
            if user is None and is_naive("recovery"):
                errors["form"] = "No account exists with that email address."
                return render_template("auth/recover.html", errors=errors, email=email_val)

            if user is not None:
                token = t10_recovery.issue_recovery_token(user)
                link = url_for("recovery.reset_password", token=token, _external=True)
                send_email(
                    user["email"],
                    "Reset your SecureShop password",
                    "Open the single-use link below within 15 minutes to reset your password.",
                    link,
                )
            flash(
                {"title": "Check your inbox",
                 "text": "If that email has an account, we sent a password reset link."},
                "info",
            )
            return redirect(url_for("auth.login"))
    return render_template("auth/recover.html", errors=errors, email=email_val)


@bp.route("/recover/<token>", methods=["GET", "POST"])
def reset_password(token):
    user = t10_recovery.peek_token_user(token)
    if user is None and not is_naive("recovery"):
        flash(
            {"title": "This recovery link does not work",
             "text": "It may be expired or already used. Please request a new one."},
            "error",
        )
        return redirect(url_for("recovery.request_recovery"))

    errors = {}
    if request.method == "POST":
        ok, err = t10_recovery.perform_reset(token, request.form)
        if ok:
            flash({"title": "Your password has been reset", "text": "You can now log in."}, "success")
            return redirect(url_for("auth.login"))
        errors["form"] = err

    target_email = user["email"] if user else ""
    needs_totp = bool(user and user["totp_secret"])
    return render_template(
        "auth/recover_reset.html",
        token=token,
        target_email=target_email,
        needs_totp=needs_totp,
        errors=errors,
    )
