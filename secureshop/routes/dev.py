"""Dev-only pages. They return 404 unless SECURESHOP_ENV=dev."""
from flask import Blueprint, abort, current_app, g, jsonify, render_template, request, session

from .. import auth_flow, db
from ..security import t09_totp
from ..security.naive import is_naive

bp = Blueprint("dev", __name__, url_prefix="/dev")


@bp.before_request
def only_in_dev_mode():
    if not current_app.config["DEV_MODE"]:
        abort(404)


def _refresh_totp_outbox():
    """Keep any TOTP message in dev_outbox updated to the current 30-second window."""
    totp_users = db.query_all("SELECT email, totp_secret FROM users WHERE totp_secret IS NOT NULL")
    for u in totp_users:
        live_code = t09_totp.totp_code(u["totp_secret"])
        db.execute(
            "UPDATE dev_outbox SET body = ?, ts = datetime('now') "
            "WHERE to_addr = ? AND subject LIKE '%TOTP code%'",
            (f"Your verification code is: {live_code}\n(TOTP refreshes every 30 seconds.)", u["email"]),
        )


def _active_email():
    """Return the email to show in /dev/inbox: query param, pending 2FA user, logged-in user, or last entered email."""
    to = request.args.get("to", "").strip().lower()
    if to:
        return to
    pending = auth_flow.pending_user()
    if pending:
        return pending["email"]
    if g.get("user"):
        return g.user["email"]
    return (session.get("last_email") or "").strip().lower()


def _emails():
    _refresh_totp_outbox()
    to = _active_email()
    if not to:
        return [], ""
    max_len = 255 if is_naive("input") else 254
    if len(to) > max_len:
        return [], to
    return db.query_all("SELECT * FROM dev_outbox WHERE to_addr = ? ORDER BY id DESC", (to,)), to


@bp.get("/inbox")
def inbox():
    emails, to = _emails()
    return render_template("dev/inbox.html", emails=emails, to=to)


@bp.get("/inbox.json")
def inbox_json():
    """Same data as JSON, used by the automated tests."""
    emails, _to = _emails()
    return jsonify([dict(e) for e in emails])
