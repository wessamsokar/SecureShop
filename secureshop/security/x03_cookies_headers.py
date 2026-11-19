"""Extra Topic X3: Secure session cookie flags and defensive HTTP headers.

Naive:  Disables HttpOnly, SameSite, and Secure on the session cookie, and omits
        defensive headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy).
Secure: Sets HttpOnly=True, SameSite=Lax, Secure=True (on HTTPS), and adds
        X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Referrer-Policy.
"""
from flask import current_app

from .naive import is_naive


def cookie_flags():
    """Return (httponly, samesite, secure) for the session cookie."""
    if is_naive("cookies"):
        return False, None, False
    return (
        True,
        current_app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
        bool(current_app.config.get("SESSION_COOKIE_SECURE", False)),
    )


def apply_security_headers(response):
    if not is_naive("cookies"):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response
