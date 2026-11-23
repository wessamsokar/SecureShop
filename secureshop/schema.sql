-- SecureShop database schema (SQLite).
-- Money is stored in integer cents. Times *_ts are Unix seconds.

CREATE TABLE users (
    id                 INTEGER PRIMARY KEY,
    email              TEXT    NOT NULL UNIQUE,
    full_name          TEXT    NOT NULL,
    password_hash      TEXT    NOT NULL,
    role               TEXT    NOT NULL DEFAULT 'customer'
                       CHECK (role IN ('customer', 'catalog_manager', 'marketing', 'admin')),
    is_confirmed       INTEGER NOT NULL DEFAULT 0,
    is_active          INTEGER NOT NULL DEFAULT 1,
    store_credit_cents INTEGER NOT NULL DEFAULT 0 CHECK (store_credit_cents >= 0),
    address            TEXT    NOT NULL DEFAULT '',
    phone              TEXT    NOT NULL DEFAULT '',
    totp_secret        TEXT,
    totp_last_step     INTEGER,
    keystroke_profile  TEXT,
    passkey_public_pem TEXT,
    created_at         TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- One-time links sent by "email" (account confirmation, later recovery).
CREATE TABLE email_tokens (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT    NOT NULL,
    token_hash  TEXT    NOT NULL UNIQUE,   -- SHA-256 of the token, never the token
    expires_ts  INTEGER NOT NULL,
    used_ts     INTEGER
);

CREATE TABLE products (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    category    TEXT    NOT NULL,
    price_cents INTEGER NOT NULL CHECK (price_cents > 0),
    stock       INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
    image       TEXT    NOT NULL DEFAULT 'default.svg',
    is_active   INTEGER NOT NULL DEFAULT 1,
    is_featured INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE coupons (
    code               TEXT    PRIMARY KEY,
    description        TEXT    NOT NULL DEFAULT '',
    kind               TEXT    NOT NULL CHECK (kind IN ('percent', 'fixed')),
    value              INTEGER NOT NULL CHECK (value > 0),  -- percent (1-100) or cents
    min_subtotal_cents INTEGER NOT NULL DEFAULT 0,
    max_discount_cents INTEGER,                              -- NULL = no cap for this coupon
    is_active          INTEGER NOT NULL DEFAULT 1,
    expires_ts         INTEGER                               -- NULL = never expires
);

CREATE TABLE newsletter (
    email       TEXT PRIMARY KEY,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    coupon_code TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Order id is a long random string (not 1, 2, 3...).
CREATE TABLE orders (
    id             TEXT    PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(id),
    status         TEXT    NOT NULL CHECK (status IN ('CREATED', 'PAID', 'CANCELLED')),
    subtotal_cents INTEGER NOT NULL,
    discount_cents INTEGER NOT NULL DEFAULT 0,
    total_cents    INTEGER NOT NULL,
    created_at     TEXT    NOT NULL DEFAULT (datetime('now')),
    paid_at        TEXT
);

-- Price is copied into the order, so later price changes do not change old orders.
CREATE TABLE order_items (
    id               INTEGER PRIMARY KEY,
    order_id         TEXT    NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id       INTEGER NOT NULL REFERENCES products(id),
    name             TEXT    NOT NULL,
    unit_price_cents INTEGER NOT NULL,
    quantity         INTEGER NOT NULL CHECK (quantity > 0)
);

-- Every coupon applied to an order is stored.
CREATE TABLE order_coupons (
    order_id       TEXT    NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    code           TEXT    NOT NULL,
    discount_cents INTEGER NOT NULL,
    PRIMARY KEY (order_id, code)
);

-- One use per coupon code per user (Topic 2).
CREATE TABLE coupon_redemptions (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code        TEXT    NOT NULL REFERENCES coupons(code) ON DELETE CASCADE,
    order_id    TEXT    NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    redeemed_at TEXT    NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (user_id, code)
);

-- Server-side sessions: the cookie only holds the random id.
CREATE TABLE sessions (
    id         TEXT    PRIMARY KEY,
    data       TEXT    NOT NULL,
    user_id    INTEGER,
    expires_ts INTEGER NOT NULL
);

CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY,
    ts      TEXT    NOT NULL DEFAULT (datetime('now')),
    event   TEXT    NOT NULL,
    user_id INTEGER,
    ip      TEXT,
    detail  TEXT    NOT NULL DEFAULT ''
);

-- Fake mailbox for dev mode only (/dev/inbox).
CREATE TABLE dev_outbox (
    id      INTEGER PRIMARY KEY,
    ts      TEXT NOT NULL DEFAULT (datetime('now')),
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body    TEXT NOT NULL,
    link    TEXT
);

CREATE INDEX idx_orders_user ON orders(user_id);
CREATE INDEX idx_sessions_user ON sessions(user_id);

-- Email 2FA codes (Topic 5).
CREATE TABLE twofa_codes (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    expires_ts INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0
);

-- Rate limiting and lockouts stored in SQLite (Topics 5 & 8).
CREATE TABLE rate_limits (
    bucket       TEXT    PRIMARY KEY,
    hits         INTEGER NOT NULL DEFAULT 0,
    reset_ts     INTEGER NOT NULL,
    locked_until INTEGER NOT NULL DEFAULT 0
);

-- One-time passkey challenges (Topic 7).
CREATE TABLE passkey_challenges (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    challenge  TEXT    NOT NULL UNIQUE,
    expires_ts INTEGER NOT NULL,
    used_ts    INTEGER
);

-- Persistent per-user shopping cart across logins.
CREATE TABLE IF NOT EXISTS user_carts (
    user_id      INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    cart_json    TEXT    NOT NULL DEFAULT '{}',
    coupons_json TEXT    NOT NULL DEFAULT '[]'
);
