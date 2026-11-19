"""Extra Topic X2: Output escaping and Content-Security-Policy against XSS.

Naive:  Marks the reflected search query as safe HTML (Markup) so raw <script> tags
        execute in the browser, and omits Content-Security-Policy.
Secure: Keeps all user values as plain strings so Jinja2 auto-escapes HTML characters,
        and sets a strict Content-Security-Policy header on every response.
"""
from markupsafe import Markup

from .naive import is_naive

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def format_search_query(q):
    """Return the search query for template rendering."""
    if is_naive("xss") and q:
        # Vulnerable: disables Jinja2 HTML escaping on reflected user input!
        return Markup(q)
    return q or ""


def apply_csp_header(response):
    if not is_naive("xss"):
        response.headers["Content-Security-Policy"] = CSP_POLICY
    return response
