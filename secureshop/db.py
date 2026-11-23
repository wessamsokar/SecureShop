"""SQLite access. Every query uses ? placeholders (parameterized SQL)."""
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from flask import current_app, g


def now_ts():
    """Current Unix time in whole seconds."""
    return int(time.time())


def connect(path):
    # isolation_level=None: autocommit, we open transactions ourselves
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS user_carts ("
        "user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, "
        "cart_json TEXT NOT NULL DEFAULT '{}', "
        "coupons_json TEXT NOT NULL DEFAULT '[]')"
    )
    return conn


def get_db():
    """One connection per request, stored in flask.g."""
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return get_db().execute(sql, params).fetchall()


def execute(sql, params=()):
    """Run one write statement. Returns the cursor (lastrowid, rowcount)."""
    return get_db().execute(sql, params)


@contextmanager
def transaction():
    """All-or-nothing block. BEGIN IMMEDIATE locks the DB for writing at once,
    so two requests cannot spend the same store credit at the same time."""
    conn = get_db()
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _needs_schema_upgrade(path):
    """True if an older SQLite file is missing columns/tables added in Stage 3."""
    if not path.exists():
        return False
    try:
        conn = connect(str(path))
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        conn.close()
        return "passkey_public_pem" not in cols
    except sqlite3.Error:
        return True


def init_db(app, reset=False):
    """Create tables and demo data when the DB file is new (or reset=True)."""
    path = Path(app.config["DB_PATH"])
    if (reset or _needs_schema_upgrade(path)) and path.exists():
        path.unlink()
    is_new = not path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not is_new:
        return
    conn = connect(str(path))
    schema = (Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")
    conn.executescript(schema)
    conn.close()
    from .seed import seed_demo_data
    with app.app_context():
        seed_demo_data()
    app.logger.info("Database created and seeded at %s", path)


def init_app(app):
    app.teardown_appcontext(close_db)
