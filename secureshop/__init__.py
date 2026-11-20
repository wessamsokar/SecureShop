"""SecureShop application factory."""
from flask import Flask, g, render_template
from markupsafe import Markup

from . import db
from .config import load_config
from .security import audit, authz, naive, x01_csrf, x02_xss_output, x03_cookies_headers
from .services.cart import cart_count
from .sessions import ServerSessionInterface

ERROR_TEXT = {
    400: ("Something is wrong with this request", "Please go back and check the form."),
    403: ("You can't open this page", "Your account does not have access to it."),
    404: ("We couldn't find this page", "The link may be old, or the item was removed."),
    405: ("This action is not allowed here", "Please use the buttons on the page."),
    413: ("That was too much data", "Please send a smaller form."),
    429: ("Too many tries", "Please wait a little and try again."),
    500: ("Something went wrong on our side", "Please try again in a moment."),
}


def money(cents):
    """1250 -> '$12.50' (integer maths, no float rounding)."""
    cents = int(cents or 0)
    return f"${cents // 100:,}.{cents % 100:02d}"


def create_app(overrides=None, reset_db=False):
    app = Flask(__name__)
    app.config.update(load_config())
    if overrides:
        app.config.update(overrides)

    naive.init_app(app)
    db.init_app(app)
    audit.init_app(app)
    app.session_interface = ServerSessionInterface()
    db.init_db(app, reset=reset_db)

    from .routes import account, admin, auth, cart, catalog, checkout, dev, newsletter, recovery
    for module in (auth, catalog, cart, checkout, account, admin, newsletter, dev, recovery):
        app.register_blueprint(module.bp)

    app.before_request(authz.load_current_user)
    app.before_request(x01_csrf.check_csrf)
    app.after_request(x02_xss_output.apply_csp_header)
    app.after_request(x03_cookies_headers.apply_security_headers)
    app.add_template_filter(money, "money")

    @app.context_processor
    def template_globals():
        return {
            "current_user": g.get("user"),
            "cart_count": cart_count(),
            "is_staff": authz.has_role(*authz.STAFF_ROLES),
            "has_role": authz.has_role,
            "naive_topics": sorted(app.config["NAIVE_TOPICS"]),
            "dev_mode": app.config["DEV_MODE"],
            "csrf_input": x01_csrf.csrf_input,
        }

    def error_page(exc):
        code = getattr(exc, "code", 500) or 500
        title, text = ERROR_TEXT.get(code, ERROR_TEXT[500])
        return render_template("errors/error.html", code=code, title=title, text=text), code

    for code in ERROR_TEXT:
        app.register_error_handler(code, error_page)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
