"""Fake email: no real mail server.

Every email is printed in the server console. In dev mode it is also
saved in dev_outbox so it can be read on /dev/inbox.
"""
from flask import current_app

from . import db


def send_email(to_addr, subject, body, link=None):
    lines = ["", "=" * 60, f"EMAIL to {to_addr}: {subject}", body]
    if link:
        lines.append(f"Link: {link}")
    lines.append("=" * 60)
    print("\n".join(lines), flush=True)

    if current_app.config["DEV_MODE"]:
        db.execute(
            "INSERT INTO dev_outbox (to_addr, subject, body, link) VALUES (?, ?, ?, ?)",
            (to_addr, subject, body, link),
        )
