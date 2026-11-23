"""Registration, email confirmation, login, logout."""
import json
import sqlite3

from flask import Blueprint, current_app, flash, g, make_response, redirect, render_template, request, session, url_for

from .. import auth_flow, db, validation
from ..mailer import send_email
from ..passwords import hash_password, needs_rehash
from ..security import t03_input_handling, t05_twofa_logic, t06_keystroke, t07_context_passkey, t08_passwords, t09_totp
from ..security.audit import log_event
from ..security.naive import is_naive
from ..tokens import consume_email_token, create_email_token

bp = Blueprint("auth", __name__)

auth_flow.register_step("twofa", "auth.login_2fa", lambda _user: True)
auth_flow.register_step("step_up", "auth.login_step_up", lambda _user: auth_flow.needs_step_up())


def send_confirmation(user_id, email):
    token = create_email_token(user_id, "confirm", current_app.config["CONFIRM_TOKEN_SECONDS"])
    link = url_for("auth.confirm", token=token, _external=True)
    send_email(email, "Confirm your SecureShop account",
               "Welcome to SecureShop! Open the link below to confirm your account. "
               "The link works once and expires in 24 hours.", link)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("catalog.home"))
    form, errors = {}, {}
    if request.method == "POST":
        form = {"email": request.form.get("email", ""), "full_name": request.form.get("full_name", "")}
        email, errors["email"] = t03_input_handling.parse_registration_email(form["email"])
        name, errors["full_name"] = validation.text(form["full_name"], "full_name", label="Full name")
        password, errors["password"] = validation.password(request.form.get("password"))
        if password and not errors.get("password"):
            policy_err = t08_passwords.check_password_policy(password, email or "", name or "")
            if policy_err:
                errors["password"] = policy_err
        if password and password != request.form.get("password_confirm", ""):
            errors["password_confirm"] = "The two passwords are not the same."
        errors = {k: v for k, v in errors.items() if v}

        if not errors:
            role = t03_input_handling.assign_registration_role(email)
            try:
                cur = db.execute(
                    "INSERT INTO users (email, full_name, password_hash, role, is_confirmed, "
                    "keystroke_profile, passkey_public_pem) VALUES (?, ?, ?, ?, 0, ?, ?)",
                    (email, name, t08_passwords.store_password_hash(password), role,
                     json.dumps(t06_keystroke.DEFAULT_PROFILE),
                     t07_context_passkey.demo_public_pem_for(email)),
                )
            except sqlite3.IntegrityError:
                errors["email"] = "This email is already registered. Please log in instead."
            else:
                session["last_email"] = email
                send_confirmation(cur.lastrowid, email)
                log_event("register", user_id=cur.lastrowid)
                return render_template("auth/check_inbox.html", email=email)
    return render_template("auth/register.html", form=form, errors=errors)


@bp.get("/confirm/<token>")
def confirm(token):
    user_id = consume_email_token(token, "confirm")
    if user_id is None:
        flash({"title": "This confirmation link does not work",
               "text": "It may be used already or expired. You can ask for a new one below."}, "error")
        return redirect(url_for("auth.resend_confirmation"))
    db.execute("UPDATE users SET is_confirmed = 1 WHERE id = ?", (user_id,))
    log_event("account_confirmed", user_id=user_id)
    flash({"title": "Your account is confirmed", "text": "You can log in now."}, "success")
    return redirect(url_for("auth.login"))


@bp.route("/confirm/resend", methods=["GET", "POST"])
def resend_confirmation():
    if request.method == "POST":
        email, err = validation.email(request.form.get("email"))
        if not err:
            session["last_email"] = email
            user = db.query_one("SELECT * FROM users WHERE email = ? AND is_confirmed = 0", (email,))
            if user:
                send_confirmation(user["id"], email)
        # Same answer for every email, so nobody can test which emails exist.
        flash({"title": "Check your inbox",
               "text": "If this email has an unconfirmed account, we sent a new link."}, "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/resend.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("catalog.home"))
    if request.method == "GET":
        if request.args.get("restart") == "1":
            session.pop("pending_login", None)
        elif auth_flow.pending_user() is not None:
            return auth_flow.continue_login()
    next_url = request.values.get("next", "")
    errors, email_value = {}, ""
    if request.method == "POST":
        email_value = request.form.get("email", "")
        password = request.form.get("password", "")
        email, err = t03_input_handling.parse_login_email(email_value)
        if email:
            session["last_email"] = email
        ip = request.remote_addr or "unknown"

        allowed, limit_msg, status = t08_passwords.check_login_allowed(ip, email or "")
        if not allowed:
            errors["form"] = limit_msg
            return render_template("auth/login.html", errors=errors, email=email_value, next=next_url), status

        user = None
        if not err and len(password) <= validation.MAX_LEN["password"]:
            user = db.query_one("SELECT * FROM users WHERE email = ?", (email,))
        if user and t08_passwords.check_password_hash(user["password_hash"], password):
            if not user["is_active"]:
                errors["form"] = "This account is blocked. Please contact support."
            elif not user["is_confirmed"]:
                errors["form"] = "Please confirm your email first. We can send you a new link."
                errors["unconfirmed"] = True
            else:
                ctx = t07_context_passkey.evaluate_context(user, request)
                if ctx["blocked"]:
                    errors["form"] = "Admin login is blocked outside allowed hours (08:00–22:00)."
                    return render_template("auth/login.html", errors=errors, email=email_value, next=next_url), 403
                ks = t06_keystroke.evaluate_keystrokes(user, request.form)
                reasons = list(ctx["reasons"])
                if ks["anomaly"]:
                    reasons.append(f"typing_{ks['reason']}")
                t08_passwords.clear_login_failures(ip, email)
                if not is_naive("passwords") and needs_rehash(user["password_hash"]):
                    db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                               (hash_password(password), user["id"]))
                return auth_flow.begin_login(user, next_url, step_up_reasons=reasons)
        else:
            t08_passwords.record_login_failure(ip, email or "")
            if is_naive("passwords"):
                errors["form"] = "Incorrect password." if user else "No account exists with that email."
            else:
                errors["form"] = "The email or password is not correct."
        log_event("login_failed", email=email_value[:254],
                  reason="blocked/unconfirmed" if user else "bad_credentials")
    return render_template("auth/login.html", errors=errors, email=email_value, next=next_url)


@bp.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    session_user = auth_flow.pending_user()
    if session_user is None and not is_naive("twofa"):
        flash({"title": "Your login expired", "text": "Please enter your email and password again."}, "error")
        return redirect(url_for("auth.login"))

    target_user = t05_twofa_logic.resolve_pending_user(session_user, request.cookies)
    if target_user is None:
        flash({"title": "Your login expired", "text": "Please log in again."}, "error")
        return redirect(url_for("auth.login"))

    uses_totp = bool(target_user["totp_secret"])
    errors = {}

    if request.method == "GET":
        pending = session.get("pending_login")
        target_sent = pending and pending.get("twofa_sent_for") == target_user["id"]
        if not uses_totp and not target_sent:
            t05_twofa_logic.issue_code(target_user)
            if pending:
                pending["twofa_sent_for"] = target_user["id"]
                session["pending_login"] = pending
        elif uses_totp and current_app.config.get("DEV_MODE") and not target_sent:
            live_code = t09_totp.totp_code(target_user["totp_secret"])
            send_email(
                target_user["email"],
                "Your SecureShop TOTP code",
                f"Your verification code is: {live_code}\n(TOTP refreshes every 30 seconds.)",
            )
            if pending:
                pending["twofa_sent_for"] = target_user["id"]
                session["pending_login"] = pending
        resp = make_response(render_template(
            "auth/twofa.html", uses_totp=uses_totp, pending_email=target_user["email"], errors=errors
        ))
        if is_naive("twofa") and "verify" not in request.cookies:
            resp.set_cookie("verify", target_user["email"])
        return resp

    code = request.form.get("code", "")
    if uses_totp:
        ok, err = t09_totp.verify_totp(target_user, code)
    else:
        ok, err = t05_twofa_logic.verify_code(target_user, code)

    if ok:
        if is_naive("twofa") and (session_user is None or target_user["id"] != session_user["id"]):
            session["pending_login"] = {"user_id": target_user["id"], "done": ["twofa"], "started_ts": db.now_ts()}
            return auth_flow.complete_login(target_user)
        auth_flow.mark_step_done("twofa")
        return auth_flow.continue_login()

    errors["form"] = err
    return render_template(
        "auth/twofa.html", uses_totp=uses_totp, pending_email=target_user["email"], errors=errors
    )


@bp.route("/login/step-up", methods=["GET", "POST"])
def login_step_up():
    user = auth_flow.pending_user()
    if user is None:
        flash({"title": "Your login expired", "text": "Please log in again."}, "error")
        return redirect(url_for("auth.login"))
    pending = session.get("pending_login") or {}
    reasons = pending.get("step_up_reasons", [])
    errors = {}

    if request.method == "POST":
        challenge = request.form.get("challenge", "")
        signature = request.form.get("signature", "")
        ok, err = t07_context_passkey.verify_passkey(user, challenge, signature)
        if ok:
            auth_flow.mark_step_done("step_up")
            return auth_flow.continue_login()
        errors["form"] = err

    challenge = t07_context_passkey.issue_challenge(user["id"])
    demo_sig = ""
    if current_app.config.get("DEV_MODE"):
        priv_pem = t07_context_passkey.demo_private_pem_for(user["email"])
        demo_sig = t07_context_passkey.sign_challenge(priv_pem, challenge)
    return render_template(
        "auth/step_up.html",
        pending_email=user["email"],
        reasons=reasons,
        challenge=challenge,
        demo_sig=demo_sig,
        errors=errors,
    )


@bp.post("/logout")
def logout():
    auth_flow.logout()
    flash({"title": "You are logged out", "text": "See you soon!"}, "info")
    return redirect(url_for("catalog.home"))
