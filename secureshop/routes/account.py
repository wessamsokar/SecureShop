"""User account: overview, profile, password, own orders."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from .. import db, validation
from ..security import t08_passwords, t09_totp
from ..security.audit import log_event
from ..security.authz import login_required
from ..services import orders
from ..sessions import end_all_sessions_for_user

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.get("")
@login_required
def overview():
    recent = orders.orders_for_user(g.user["id"])[:3]
    return render_template("account/overview.html", recent=recent)


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    errors = {}
    form = dict(g.user)
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("full_name", "address", "phone")}
        name, errors["full_name"] = validation.text(form["full_name"], "full_name", label="Full name")
        address, errors["address"] = validation.text(form["address"], "address", required=False)
        phone, errors["phone"] = validation.phone(form["phone"])
        errors = {k: v for k, v in errors.items() if v}
        if not errors:
            db.execute("UPDATE users SET full_name = ?, address = ?, phone = ? WHERE id = ?",
                       (name, address, phone, g.user["id"]))
            log_event("profile_updated")
            flash({"title": "Your profile was saved."}, "success")
            return redirect(url_for("account.profile"))
    return render_template("account/profile.html", form=form, errors=errors)


@bp.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    errors = {}
    if request.method == "POST":
        current = request.form.get("current_password", "")
        if len(current) > validation.MAX_LEN["password"] or not t08_passwords.check_password_hash(g.user["password_hash"], current):
            errors["current_password"] = "Your current password is not correct."
        new, err = validation.password(request.form.get("new_password"), "New password")
        if err:
            errors["new_password"] = err
        else:
            policy_err = t08_passwords.check_password_policy(new, g.user["email"], g.user["full_name"])
            if policy_err:
                errors["new_password"] = policy_err
            elif new != request.form.get("new_password_confirm", ""):
                errors["new_password_confirm"] = "The two passwords are not the same."
        if not errors:
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (t08_passwords.store_password_hash(new), g.user["id"]))
            end_all_sessions_for_user(g.user["id"])  # log out other devices
            session.rotate()                          # keep this device, with a new id
            log_event("password_changed")
            flash({"title": "Your password was changed",
                   "text": "Other devices were logged out."}, "success")
            return redirect(url_for("account.overview"))
        log_event("password_change_failed")
    return render_template("account/password.html", errors=errors)


@bp.route("/security", methods=["GET", "POST"])
@login_required
def security():
    errors = {}
    if request.method == "POST":
        action = request.form.get("action")
        if action == "enable_totp" and not g.user["totp_secret"]:
            secret = session.get("pending_totp_secret")
            ok, err = t09_totp.verify_totp({"id": g.user["id"], "totp_secret": secret}, request.form.get("code"))
            if ok:
                db.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, g.user["id"]))
                session.pop("pending_totp_secret", None)
                log_event("totp_enabled")
                flash({"title": "Authenticator app enabled"}, "success")
                return redirect(url_for("account.security"))
            errors["form"] = err
        elif action == "disable_totp" and g.user["role"] != "admin":
            db.execute("UPDATE users SET totp_secret = NULL, totp_last_step = NULL WHERE id = ?", (g.user["id"],))
            log_event("totp_disabled")
            flash({"title": "Switched back to email codes"}, "info")
            return redirect(url_for("account.security"))

    pending_secret = session.get("pending_totp_secret")
    if not g.user["totp_secret"] and not pending_secret:
        pending_secret = t09_totp.generate_secret()
        session["pending_totp_secret"] = pending_secret
    return render_template("account/security.html", pending_secret=pending_secret, errors=errors)


@bp.get("/orders")
@login_required
def order_list():
    return render_template("account/orders.html", orders=orders.orders_for_user(g.user["id"]))


@bp.get("/orders/<order_id>")
@login_required
def order_detail(order_id):
    order = orders.get_order(order_id, g.user["id"])
    if order is None:
        abort(404)
    return render_template("account/order_detail.html", order=order,
                           items=orders.order_items(order_id), coupons=orders.order_coupons(order_id))
