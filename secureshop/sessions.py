"""Server-side sessions stored in SQLite.

Flask's default session is a signed cookie that the user can read.
Here the cookie only carries a random id; all data stays on the server.
"""
import json
import secrets

from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

from . import db
from .security import x03_cookies_headers


class ServerSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None):
        def on_update(s):
            s.modified = True

        super().__init__(initial, on_update)
        self.sid = sid
        self.old_sid = None
        self.modified = False

    def rotate(self):
        """Use a new random id (call on login and logout: stops session fixation)."""
        if self.sid:
            self.old_sid = self.sid
        self.sid = None
        self.modified = True


class ServerSessionInterface(SessionInterface):
    def open_session(self, app, request):
        sid = request.cookies.get(self.get_cookie_name(app), "")
        if 0 < len(sid) <= 64:
            row = db.query_one(
                "SELECT data FROM sessions WHERE id = ? AND expires_ts > ?",
                (sid, db.now_ts()),
            )
            if row:
                return ServerSession(json.loads(row["data"]), sid=sid)
        return ServerSession()

    def save_session(self, app, session, response):
        name = self.get_cookie_name(app)
        path = self.get_cookie_path(app)
        domain = self.get_cookie_domain(app)

        if session.old_sid:  # old id after rotate() is destroyed
            db.execute("DELETE FROM sessions WHERE id = ?", (session.old_sid,))
            session.old_sid = None

        if not session:  # empty session: remove it completely
            if session.sid:
                db.execute("DELETE FROM sessions WHERE id = ?", (session.sid,))
            if session.modified or session.sid:
                response.delete_cookie(name, path=path, domain=domain)
            return

        if session.sid is None:
            session.sid = secrets.token_urlsafe(32)  # 256 random bits
        expires = db.now_ts() + app.config["SESSION_IDLE_SECONDS"]
        db.execute(
            "INSERT INTO sessions (id, data, user_id, expires_ts) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET data = excluded.data, "
            "user_id = excluded.user_id, expires_ts = excluded.expires_ts",
            (session.sid, json.dumps(dict(session)), session.get("user_id"), expires),
        )
        httponly, samesite, secure = x03_cookies_headers.cookie_flags()
        response.set_cookie(
            name,
            session.sid,
            httponly=httponly,
            secure=secure,
            samesite=samesite,
            path=path,
            domain=domain,
        )
        response.vary.add("Cookie")


def end_all_sessions_for_user(user_id):
    """Log a user out everywhere (used after password change)."""
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def purge_expired():
    db.execute("DELETE FROM sessions WHERE expires_ts <= ?", (db.now_ts(),))
