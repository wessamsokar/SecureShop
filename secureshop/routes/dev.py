"""Dev-only pages. They return 404 unless SECURESHOP_ENV=dev."""
from flask import Blueprint, abort, current_app, jsonify, render_template, request

from .. import db
from ..security.naive import is_naive

bp = Blueprint("dev", __name__, url_prefix="/dev")


@bp.before_request
def only_in_dev_mode():
    if not current_app.config["DEV_MODE"]:
        abort(404)


def _emails():
    to = request.args.get("to", "").strip().lower()
    if to:
        max_len = 255 if is_naive("input") else 254
        if len(to) > max_len:
            return [], to
        return db.query_all("SELECT * FROM dev_outbox WHERE to_addr = ? ORDER BY id DESC", (to,)), to
    return db.query_all("SELECT * FROM dev_outbox ORDER BY id DESC LIMIT 100"), ""


@bp.get("/inbox")
def inbox():
    emails, to = _emails()
    return render_template("dev/inbox.html", emails=emails, to=to)


@bp.get("/inbox.json")
def inbox_json():
    """Same data as JSON, used by the automated tests."""
    emails, _to = _emails()
    return jsonify([dict(e) for e in emails])
