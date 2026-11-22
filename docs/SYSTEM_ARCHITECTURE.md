# SecureShop – System Architecture (Simple English Guide)

This document explains how SecureShop works inside. Every file name, function name, and table name comes directly from the real code.

---

## 1. Short Overview

- **What SecureShop is:** A small online shop built for the CET431 Software Security course. Users can sign up, confirm their email, log in with two-factor authentication (2FA) and passkey step-up, browse products, use a cart and coupons, sign up for a newsletter, pay with store credit, and view their orders. Staff accounts manage users, products, and coupons in an admin panel.
- **The stack:**
  - **Backend:** Python (`Flask 3.1.3`, `Werkzeug 3.1.9`)
  - **Database:** `SQLite` (`sqlite3` with `?` parameterized SQL queries only)
  - **Templates:** `Jinja2 3.1.6` (with automatic HTML escaping)
  - **Frontend:** Plain HTML, custom CSS (`tokens.css`, `base.css`, `components.css`, `pages.css`), and small JavaScript files (`app.js`, `keystroke.js`) — no CSS framework
  - **Security libraries:** `argon2-cffi 25.1.0` (Argon2id password hashes) and `cryptography 50.0.2` (ECDSA P-256 passkey signatures)
  - **Tests:** `pytest 9.2.0` and `requests 2.34.2`
- **How to run it on Windows:**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
  .\.venv\Scripts\python.exe run.py
  ```
  Then open `http://127.0.0.1:5000`.

---

## 2. Folder Map of the Project

```text
SecureShop/
├── run.py                             # Starts the app on 127.0.0.1 (options: --port, --https, --reset-db, --db, --prod)
├── requirements.txt                   # Exact pinned Python packages
├── README.md                          # Setup commands, test accounts, naive flags, architecture summary
├── LIBRARIES.md                       # Every library and font with version, purpose, licence, and source link
├── SECURITY_MATRIX.md                 # 13-row Security Coverage Matrix (Topics 1-10 and Extra X1-X3)
├── .env.example                       # Example environment variables (SECURESHOP_ENV, SECURESHOP_NAIVE, etc.)
├── secureshop/
│   ├── __init__.py                    # create_app(): sets up DB, sessions, blueprints, hooks, and error pages
│   ├── config.py                      # load_config(): reads environment variables and sets limits
│   ├── db.py                          # SQLite connection, query_one(), query_all(), execute(), transaction()
│   ├── schema.sql                     # All 14 SQLite tables and indexes
│   ├── seed.py                        # seed_demo_data(): demo users, products, and coupons
│   ├── sessions.py                    # ServerSessionInterface: stores sessions in SQLite, rotates session IDs
│   ├── auth_flow.py                   # Multi-step login flow (pending_login -> twofa -> step_up -> complete_login)
│   ├── passwords.py                   # Argon2id hash_password(), verify_password(), needs_rehash()
│   ├── tokens.py                      # create_email_token(), consume_email_token() (SHA-256 hashed tokens)
│   ├── mailer.py                      # send_email(): prints to console and saves to dev_outbox in dev mode
│   ├── validation.py                  # Server-side input checks (lengths, email, password, phone, coupon, money)
│   ├── routes/
│   │   ├── auth.py                    # /register, /confirm/<token>, /login, /login/2fa, /login/step-up, /logout
│   │   ├── recovery.py                # /recover, /recover/<token>
│   │   ├── catalog.py                 # /, /products, /products/<product_id>
│   │   ├── cart.py                    # /cart, /cart/add, /cart/update, /cart/remove, /cart/coupon
│   │   ├── checkout.py                # /checkout, /orders/<id>/pay, /orders/<id>/confirmation, /orders/<id>/cancel
│   │   ├── account.py                 # /account, /account/profile, /account/password, /account/security, /account/orders
│   │   ├── admin.py                   # /admin, /admin/users, /admin/products, /admin/coupons, /admin/audit
│   │   ├── newsletter.py              # /newsletter (sends SIGNUP30 coupon)
│   │   └── dev.py                     # /dev/inbox, /dev/inbox.json (returns 404 when not in dev mode)
│   ├── services/
│   │   ├── cart.py                    # get_cart(), save_cart(), priced_cart()
│   │   ├── coupons.py                 # find_coupon(), check_coupon(), discount_for(), compute_discounts()
│   │   └── orders.py                  # create_order(), pay_with_credit(), get_order(), cancel_order()
│   ├── security/                      # All security modules (listed in Section 7 below)
│   ├── data/
│   │   └── common_passwords.txt       # Offline list of weak/breached passwords (checked by t08_passwords.py)
│   ├── templates/                     # Jinja2 HTML templates (base.html, partials/, auth/, shop/, checkout/, account/, admin/, errors/, dev/)
│   └── static/                        # css/ (tokens, base, components, pages), js/ (app.js, keystroke.js), img/, fonts/
├── tests/
│   ├── conftest.py                    # LiveServer fixture (free port + temporary DB) and login_as() helper
│   ├── evidence.py                    # record(): saves naive vs secure JSON results to evidence/
│   ├── functional/test_features.py    # 6 end-to-end tests for all shop features
│   └── attacks/                       # test_group_a.py, test_group_b.py, test_group_c.py, test_group_d.py
├── evidence/                          # 13 generated JSON evidence files (t01..t10, x01..x03)
├── tools/collect_evidence.py          # Runs all attack tests and verifies all 13 evidence JSON files
└── docs/                              # SECURITY_DESIGN_REPORT.md, ATTACK_EVIDENCE_REPORT.md, REDTEAM_REPORT.md, INSTRUCTOR_QA.md, SYSTEM_ARCHITECTURE.md
```

---

## 3. Request Flow Diagram

This diagram shows what happens on every HTTP request from the browser to SQLite and back:

```mermaid
flowchart TD
  B["Browser (HTML / CSS / JS)"] -->|"1. HTTP Request + Cookie: secureshop_session=<sid>"| SI["ServerSessionInterface.open_session() (sessions.py)"]
  SI -->|"SELECT data FROM sessions WHERE id = ? AND expires_ts > ?"| DB[("SQLite Database (db.py)")]
  SI -->|"2. Before-request hooks (__init__.py)"| BR1["naive._only_local_clients() (if any naive flag is on, blocks non-loopback IP)"]
  BR1 --> BR2["authz.load_current_user() (loads g.user from session['user_id'])"]
  BR2 --> BR3["x01_csrf.check_csrf() (verifies csrf_token on POST / PUT / DELETE / PATCH)"]
  BR3 -->|"3. Route handler"| RT["Flask Blueprints (routes/auth.py, catalog.py, cart.py, checkout.py, account.py, admin.py, newsletter.py, recovery.py, dev.py)"]
  RT -->|"Calls business rules"| SV["Services (services/cart.py, coupons.py, orders.py)"]
  RT -->|"Calls security checks"| SEC["Security Modules (security/t01..t10, x01..x03, ratelimit.py, audit.py)"]
  SV --> SEC
  SV -->|"Parameterized SQL (?)"| DB
  SEC -->|"Parameterized SQL (?)"| DB
  RT -->|"4. Render Jinja2 template (auto-escaped + csrf_input())"| AR1["x02_xss_output.apply_csp_header() (adds Content-Security-Policy)"]
  AR1 --> AR2["x03_cookies_headers.apply_security_headers() (adds X-Frame-Options, X-Content-Type-Options, Referrer-Policy)"]
  AR2 --> SS["ServerSessionInterface.save_session() (saves session to SQLite + sets HttpOnly, SameSite=Lax cookie)"]
  SS -->|"5. HTTP Response"| B
```

---

## 4. Login Flow Diagram

This diagram shows the multi-step login in `routes/auth.py` and `auth_flow.py`:

```mermaid
flowchart TD
  A["POST /login (email, password, keystroke_json)"] --> RL{"t08_passwords.check_login_allowed() (rate_limits table)"}
  RL -->|"Locked (5 acct fails or 20 IP fails)"| E429["HTTP 429 Too Many Tries"]
  RL -->|"Allowed"|EM["t03_input_handling.parse_login_email()"]
  EM --> PW{"t08_passwords.check_password_hash() (Argon2id)"}
  PW -->|"Wrong email or password"| FAIL["t08_passwords.record_login_failure() + generic error message"]
  PW -->|"Password OK"| CTX["t07_context_passkey.evaluate_context() (Haversine <= 50 km, hour in 8..22)"]
  CTX -->|"Admin outside hours [8, 22)"| E403["HTTP 403 Blocked + logged"]
  CTX -->|"Allowed"| KS["t06_keystroke.evaluate_keystrokes() (server computes z-score from dwell_ms & flight_ms)"]
  KS --> BL["auth_flow.begin_login(): session.rotate() + saves session['pending_login'] in SQLite"]
  BL --> TFA["GET / POST /login/2fa"]
  TFA -->|"User has totp_secret"| TOTP{"t09_totp.verify_totp() (checks code & updates totp_last_step)"}
  TFA -->|"User uses email 2FA"| E2FA{"t05_twofa_logic.verify_code() (6-digit hash in twofa_codes, max 5 tries)"}
  TOTP -->|"Invalid or replayed"| TFA
  E2FA -->|"Invalid or locked"| TFA
  TOTP -->|"Valid"| SU{"auth_flow.needs_step_up()? (location > 50 km, hour outside 8..22, or typing z > 2.5)"}
  E2FA -->|"Valid"| SU
  SU -->|"No anomaly"| DONE["auth_flow.complete_login(): session.rotate() + sets session['user_id']"]
  SU -->|"Anomaly detected"| PK["GET / POST /login/step-up: t07_context_passkey.issue_challenge()"]
  PK --> VP{"t07_context_passkey.verify_passkey() (single-use challenge + ECDSA P-256 signature)"}
  VP -->|"Invalid signature or reused challenge"| PK
  VP -->|"Valid signature"| DONE
```

---

## 5. Checkout Flow Diagram

This diagram shows how an item goes from the cart to a confirmed order (`routes/cart.py`, `routes/checkout.py`, `services/cart.py`, `services/orders.py`):

```mermaid
flowchart LR
  C1["POST /cart/add or /cart/update (routes/cart.py)"] -->|"t01_client_trust ignores client price; saves quantity 1..10"| S1["session['cart'] in SQLite"]
  C2["POST /cart/coupon (routes/cart.py)"] -->|"t02_coupons.can_apply_coupon() (unique, max 2, not in coupon_redemptions)"| S2["session['coupons'] in SQLite"]
  S1 --> PC["cart.priced_cart(): reads products.price_cents from DB + t02_coupons.cap_total_discount() (max 40%)"]
  S2 --> PC
  PC -->|"POST /checkout (routes/checkout.py)"| CO["orders.create_order() (BEGIN IMMEDIATE): cancels old CREATED orders, inserts orders (status='CREATED'), order_items, order_coupons"]
  CO -->|"Redirect to /orders/<order_id>/pay"| PAY["POST /orders/<order_id>/pay"]
  PAY --> TX["orders.pay_with_credit() (BEGIN IMMEDIATE): 1. t04_workflow.can_pay_order() checks status=='CREATED' 2. t02_coupons.validate_and_redeem_at_payment() inserts coupon_redemptions 3. deducts products.stock >= qty 4. deducts users.store_credit_cents >= total_cents 5. sets status='PAID', paid_at=datetime('now')"]
  TX -->|"Clears cart & redirects"| CONF["GET /orders/<order_id>/confirmation: t04_workflow.can_view_confirmation() checks status=='PAID' (read-only)"]
```

---

## 6. Database Diagram (All 14 Tables from `schema.sql`)

```mermaid
erDiagram
  users ||--o{ email_tokens : "user_id"
  users ||--o{ orders : "user_id"
  users ||--o{ coupon_redemptions : "user_id"
  users ||--o| twofa_codes : "user_id"
  users ||--o{ passkey_challenges : "user_id"
  users ||--o{ newsletter : "user_id"
  orders ||--|{ order_items : "order_id"
  orders ||--o{ order_coupons : "order_id"
  orders ||--o{ coupon_redemptions : "order_id"
  products ||--o{ order_items : "product_id"
  coupons ||--o{ coupon_redemptions : "code"

  users {
    INTEGER id PK
    TEXT email UK
    TEXT full_name
    TEXT password_hash
    TEXT role
    INTEGER is_confirmed
    INTEGER is_active
    INTEGER store_credit_cents
    TEXT address
    TEXT phone
    TEXT totp_secret
    INTEGER totp_last_step
    TEXT keystroke_profile
    TEXT passkey_public_pem
    TEXT created_at
  }
  email_tokens {
    INTEGER id PK
    INTEGER user_id FK
    TEXT purpose
    TEXT token_hash UK
    INTEGER expires_ts
    INTEGER used_ts
  }
  products {
    INTEGER id PK
    TEXT name
    TEXT description
    TEXT category
    INTEGER price_cents
    INTEGER stock
    TEXT image
    INTEGER is_active
    INTEGER is_featured
    TEXT created_at
  }
  coupons {
    TEXT code PK
    TEXT description
    TEXT kind
    INTEGER value
    INTEGER min_subtotal_cents
    INTEGER max_discount_cents
    INTEGER is_active
    INTEGER expires_ts
  }
  newsletter {
    TEXT email PK
    INTEGER user_id FK
    TEXT coupon_code
    TEXT created_at
  }
  orders {
    TEXT id PK
    INTEGER user_id FK
    TEXT status
    INTEGER subtotal_cents
    INTEGER discount_cents
    INTEGER total_cents
    TEXT created_at
    TEXT paid_at
  }
  order_items {
    INTEGER id PK
    TEXT order_id FK
    INTEGER product_id FK
    TEXT name
    INTEGER unit_price_cents
    INTEGER quantity
  }
  order_coupons {
    TEXT order_id PK,FK
    TEXT code PK
    INTEGER discount_cents
  }
  coupon_redemptions {
    INTEGER user_id PK,FK
    TEXT code PK,FK
    TEXT order_id FK
    TEXT redeemed_at
  }
  sessions {
    TEXT id PK
    TEXT data
    INTEGER user_id
    INTEGER expires_ts
  }
  twofa_codes {
    INTEGER user_id PK,FK
    TEXT code_hash
    INTEGER expires_ts
    INTEGER attempts
  }
  rate_limits {
    TEXT bucket PK
    INTEGER hits
    INTEGER reset_ts
    INTEGER locked_until
  }
  passkey_challenges {
    INTEGER id PK
    INTEGER user_id FK
    TEXT challenge UK
    INTEGER expires_ts
    INTEGER used_ts
  }
  audit_log {
    INTEGER id PK
    TEXT ts
    TEXT event
    INTEGER user_id
    TEXT ip
    TEXT detail
  }
  dev_outbox {
    INTEGER id PK
    TEXT ts
    TEXT to_addr
    TEXT subject
    TEXT body
    TEXT link
  }
```

---

## 7. Table of Security Modules (`secureshop/security/`)

| File in `secureshop/security/` | Topic | Flag Name (`SECURESHOP_NAIVE`) | Where It Is Called From |
|---|---|---|---|
| `naive.py` | Naive flag registry & localhost guard | *(all flags)* | `run.py` (`check_bind_host`), `secureshop/__init__.py` (`init_app`), and every `t01..t10`, `x01..x03` module (`is_naive`) |
| `audit.py` | Security event logging (`audit_log` + `logs/security.log`) | *(always on)* | `secureshop/__init__.py` (`init_app`), routes (`auth.py`, `checkout.py`, `account.py`, `admin.py`, `newsletter.py`), and security modules |
| `authz.py` | Access control (`load_current_user`, `login_required`, `role_required`, `safe_next`) | *(always on)* | `secureshop/__init__.py`, `auth_flow.py`, `routes/cart.py`, `routes/checkout.py`, `routes/account.py`, `routes/admin.py`, `routes/newsletter.py` |
| `ratelimit.py` | SQLite rate limits & lockouts (`is_locked`, `record_failure`, `clear`) | *(used by topics 5, 8, 10)* | `t05_twofa_logic.py`, `t08_passwords.py`, `t10_recovery.py` |
| `t01_client_trust.py` | 1. Excessive trust in client-side controls | `client_trust` | `routes/cart.py` (`add`, `update`), `services/cart.py` (`cart_count`, `priced_cart`) |
| `t02_coupons.py` | 2. Flawed enforcement of business rules (coupons) | `coupons` | `routes/cart.py` (`apply_coupon`), `services/cart.py` (`priced_cart`), `services/orders.py` (`pay_with_credit`) |
| `t03_input_handling.py` | 3. Inconsistent handling of exceptional input | `input` | `routes/auth.py` (`register`, `login`) |
| `t04_workflow.py` | 4. Insufficient workflow validation | `workflow` | `routes/checkout.py` (`confirmation`), `services/orders.py` (`pay_with_credit`) |
| `t05_twofa_logic.py` | 5. 2FA broken logic | `twofa` | `routes/auth.py` (`login_2fa`) |
| `t06_keystroke.py` | 6. Typing / keystroke anomaly detection | `keystroke` | `routes/auth.py` (`login`), `seed.py` (`DEFAULT_PROFILE`) |
| `t07_context_passkey.py` | 7. Location (Haversine), time window & passkey | `context` | `routes/auth.py` (`login`, `login_step_up`), `seed.py` (`DEMO_PUBLIC_PEM`) |
| `t08_passwords.py` | 8. Password storage & brute-force protection | `passwords` | `routes/auth.py` (`register`, `login`), `routes/account.py` (`change_password`), `security/t10_recovery.py` (`perform_reset`) |
| `t09_totp.py` | 9. TOTP replay protection | `totp` | `routes/auth.py` (`login_2fa`), `routes/account.py` (`security`), `security/t10_recovery.py` (`perform_reset`) |
| `t10_recovery.py` | 10. Hardened account recovery | `recovery` | `routes/recovery.py` (`request_recovery`, `reset_password`) |
| `x01_csrf.py` | Extra X1. CSRF tokens on state-changing forms | `csrf` | `secureshop/__init__.py` (`before_request(x01_csrf.check_csrf)` and template global `csrf_input`) |
| `x02_xss_output.py` | Extra X2. Output escaping & Content-Security-Policy | `xss` | `routes/catalog.py` (`products`), `secureshop/__init__.py` (`after_request(x02_xss_output.apply_csp_header)`) |
| `x03_cookies_headers.py` | Extra X3. Secure session cookie flags & headers | `cookies` | `sessions.py` (`save_session`), `secureshop/__init__.py` (`after_request(x03_cookies_headers.apply_security_headers)`) |

---

## 8. The Naive / Secure Switch (`secureshop/security/naive.py`)

- **How `SECURESHOP_NAIVE` is read:**
  1. `config.py` reads the environment variable `SECURESHOP_NAIVE` into `app.config["NAIVE_RAW"]` (empty `""` by default).
  2. When the app starts, `naive.init_app(app)` calls `parse_topics(raw)`, which splits the comma-separated names into a `frozenset` stored in `app.config["NAIVE_TOPICS"]`.
  3. If `SECURESHOP_NAIVE=all`, every name in `KNOWN_TOPICS` is turned on. If an unknown topic name is given, `parse_topics()` raises `ValueError` so the app refuses to start (fail secure).
  4. Inside each security module, `is_naive("topic_name")` checks if `"topic_name"` is in `current_app.config["NAIVE_TOPICS"]`.
- **Why naive mode only runs on localhost:**
  1. **Startup guard (`check_bind_host`):** `run.py` always binds to `HOST = "127.0.0.1"` and calls `check_bind_host(HOST, topics)`. If any naive flag is on and the host is not in `{"127.0.0.1", "localhost", "::1"}`, it stops immediately with `SystemExit`.
  2. **Per-request guard (`_only_local_clients`):** When any naive flag is on, `naive.init_app(app)` registers `_only_local_clients()` on `app.before_request`. It checks `ipaddress.ip_address(request.remote_addr).is_loopback` on every request and aborts with HTTP 403 if the request is not from the same computer.
  3. **Visible warning banner:** `base.html` checks `{% if naive_topics %}` and displays a red warning banner at the top of every page listing the active naive topics.

---

## 9. Trust Boundaries (Browser vs. Server)

| What the Browser Sends (Never Trusted) | What Only the Server Controls (Trusted in SQLite) |
|---|---|
| `secureshop_session` cookie (contains only the random 256-bit session ID string) | All session contents in the `sessions` table (`user_id`, `pending_login`, `cart`, `coupons`, `csrf_token`) |
| Form fields `product_id`, `quantity`, and any tampered `price` or `price_cents` | Real unit prices (`products.price_cents`), available stock (`products.stock`), and calculated order totals |
| Submitted coupon `code` | Coupon rules (`coupons` table), 40% order discount cap, and single-use history (`coupon_redemptions` table) |
| Registration `email`, `full_name`, `password`, and any tampered `role` field | Max length checks (rejecting >254 without truncation) and explicit assignment of `role = 'customer'` |
| URL query parameters like `?order-confirmed=true` or `order_id` | Order state machine (`CREATED -> PAID` in `orders.status`) and ownership check (`orders.user_id == g.user["id"]`) |
| Any tampered `verify` cookie or 2FA `code` | Who is logging in (`session["pending_login"]["user_id"]`), 6-digit code hash (`twofa_codes`), 5-try lockout (`rate_limits`), and used TOTP step (`users.totp_last_step`) |
| Raw `keystroke_json` arrays and any spoofed `client_z_score` / `keystroke_anomaly` fields | Enrolled `users.keystroke_profile`, server-side z-score calculation (`t06_keystroke.py`), and the step-up decision |
| Form `client_lat` / `client_lon`, `challenge`, and passkey `signature` | Haversine distance from `(30.0444, 31.2357)`, `[8, 22)` allowed hours, single-use `passkey_challenges`, and ECDSA P-256 verification with `users.passkey_public_pem` |
| Recovery form `full_name`, `totp_code`, `password`, and any tampered hidden `email` field | Target user looked up strictly from `email_tokens.token_hash` (SHA-256), identity proofing check, and revocation of old sessions |

---

## 10. How to Add a New Security Topic in Phase 2

Adding a new security topic in Phase 2 takes 5 small steps without changing the rest of the architecture:

1. **Register the flag name:** Add the short topic name (for example `"push"` or `"new_topic"`) to `KNOWN_TOPICS` in [`secureshop/security/naive.py`](../secureshop/security/naive.py).
2. **Create one security module:** Create `secureshop/security/t11_<name>.py` with both the naive branch (`if is_naive("<name>"): ...`) and the secure branch side by side, calling `log_event(...)` from `secureshop/security/audit.py` when an attack is blocked.
3. **Add any new database table or column (if needed):** Add the table or column to [`secureshop/schema.sql`](../secureshop/schema.sql) and any demo seed values to [`secureshop/seed.py`](../secureshop/seed.py).
4. **Call the module from the route or service:** Import your new module in the relevant file in `secureshop/routes/` or `secureshop/services/` (or register a login step with `auth_flow.register_step()`).
5. **Write the attack test and matrix row:** Add a test function in `tests/attacks/` that runs the attack against `LiveServer(..., naive="<name>")` (asserting the attack works) and `LiveServer(..., naive="")` (asserting the attack fails), calls `record("t11_<name>", ...)` to save `evidence/t11_<name>.json`, and adds one row to [`SECURITY_MATRIX.md`](../SECURITY_MATRIX.md).
