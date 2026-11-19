"""Naive-mode flag registry.

SECURESHOP_NAIVE=coupons,workflow  -> only these topics use the vulnerable code.
SECURESHOP_NAIVE=all               -> every topic is vulnerable.
Empty (default)                    -> everything is secure.
Naive mode is for local testing only: it works only on localhost.
"""
import ipaddress

from flask import abort, current_app, request

# One name per topic. Phase 2 topics are added to this set.
KNOWN_TOPICS = frozenset({
    "client_trust",  # t01
    "coupons",       # t02
    "input",         # t03
    "workflow",      # t04
    "twofa",         # t05
    "keystroke",     # t06
    "context",       # t07
    "passwords",     # t08
    "totp",          # t09
    "recovery",      # t10
    "push",          # t11 (optional)
    "csrf",          # x01
    "xss",           # x02
    "cookies",       # x03
})

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def parse_topics(raw):
    """Turn 'a,b' into a set. Unknown names stop the app (fail secure)."""
    names = {part.strip().lower() for part in (raw or "").split(",") if part.strip()}
    if "all" in names:
        return KNOWN_TOPICS
    unknown = names - KNOWN_TOPICS
    if unknown:
        raise ValueError(f"Unknown SECURESHOP_NAIVE topic(s): {', '.join(sorted(unknown))}")
    return frozenset(names)


def init_app(app):
    app.config["NAIVE_TOPICS"] = parse_topics(app.config.get("NAIVE_RAW", ""))
    if app.config["NAIVE_TOPICS"]:
        app.before_request(_only_local_clients)


def is_naive(topic):
    """True if this topic must run its vulnerable version."""
    if topic not in KNOWN_TOPICS:
        raise KeyError(f"Unknown topic {topic}")
    return topic in current_app.config["NAIVE_TOPICS"]


def check_bind_host(host, topics):
    """Called by run.py: refuse to serve naive code on a public interface."""
    if topics and host not in LOCAL_HOSTS:
        raise SystemExit(
            f"Refusing to start: naive mode ({', '.join(sorted(topics))}) "
            f"is allowed only on localhost, not on {host}."
        )


def _only_local_clients():
    """Second guard: in naive mode answer only requests from this computer."""
    try:
        if ipaddress.ip_address(request.remote_addr or "").is_loopback:
            return None
    except ValueError:
        pass
    abort(403)
