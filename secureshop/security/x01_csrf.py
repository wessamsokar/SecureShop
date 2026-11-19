"""Extra Topic X1: CSRF protection on all state-changing requests.

Naive:  Does not render or check CSRF tokens on POST requests.
Secure: Generates a 256-bit random token per session, embeds it in every POST form
        via csrf_input(), and rejects any POST/PUT/DELETE/PATCH without a matching token (403).
"""
import secrets

from flask import abort, request, session
from markupsafe import Markup

from .audit import log_event
from .naive import is_naive

STATE_CHANGING_METHODS = ("POST", "PUT", "DELETE", "PATCH")


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def csrf_input():
    if is_naive("csrf"):
        return Markup("")
    token = get_csrf_token()
    return Markup(f'<input type="hidden" name="csrf_token" value="{token}">')


def check_csrf():
    if request.method not in STATE_CHANGING_METHODS:
        return
    if is_naive("csrf"):
        return
    expected = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    if not expected or not submitted or not secrets.compare_digest(expected, submitted):
        log_event("csrf_blocked", path=request.path)
        abort(403)
