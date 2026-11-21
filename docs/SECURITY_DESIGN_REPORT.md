# SecureShop – Security Design Report (Phase 1 Draft)

## 1. System Overview & Security Goals
SecureShop is a web-based e-commerce store built with Python Flask and SQLite. Customers browse products, manage a session cart, apply discount coupons, subscribe to a newsletter, and pay for orders using store credit. Staff accounts manage users, products, and coupons through an admin panel.

Our core security goals are:
1. **Integrity of commercial transactions:** Product prices, quantities, coupon discounts, store credit balances, and order state transitions must never be manipulated by client input or out-of-order requests.
2. **Strong authentication & session security:** Passwords must resist offline cracking and online brute force; multi-factor authentication (email 2FA, TOTP, and risk-based passkey step-up) must not be bypassable via cookie tampering, replay, or client-reported risk scores.
3. **Least privilege & separation of duties:** Registration always creates a `customer`; staff roles (`catalog_manager`, `marketing`, `admin`) are restricted to their own routes, and admins cannot alter their own role, active status, or store credit.
4. **Defense in depth:** Parameterized SQL queries everywhere, strict input length validation without truncation, per-session CSRF tokens, contextual HTML escaping with Content-Security-Policy, and an append-only security audit log.

---

## 2. Threat Model

### 2.1 High-Value Assets
| Asset | Storage Location | Security Property Needed |
|---|---|---|
| User credentials & 2FA secrets (`password_hash`, `totp_secret`, `passkey_public_pem`) | `users` table (`schema.sql`) | Confidentiality, Integrity |
| Server-side session data (`sessions.data`, `pending_login`) | `sessions` table (`sessions.py`) | Confidentiality, Integrity, Authenticity |
| Store credit balances (`users.store_credit_cents`) & product stock (`products.stock`) | `users`, `products` tables | Integrity, Atomic consistency |
| Orders, line items & coupon redemptions (`orders`, `order_items`, `coupon_redemptions`) | SQLite database | Integrity, Non-repudiation |
| Single-use tokens & challenges (`email_tokens`, `twofa_codes`, `passkey_challenges`) | SQLite database | Confidentiality (hashed), Single-use integrity |
| Security audit trail (`audit_log`, `logs/security.log`) | SQLite + filesystem | Integrity (read-only in UI) |

### 2.2 Entry Points (Attack Surface)
Every route, form field, query parameter, cookie, and HTTP header in SecureShop is treated as untrusted input:
1. **Authentication & Recovery (`routes/auth.py`, `routes/recovery.py`):**
   - `POST /register` (`full_name`, `email`, `password`, `password_confirm`)
   - `GET /confirm/<token>`, `POST /confirm/resend` (`email`)
   - `POST /login` (`email`, `password`, `next`, `keystroke_json`, plus dev headers `X-Simulated-Location`, `X-Simulated-Hour`)
   - `GET/POST /login/2fa` (`code`, cookies)
   - `GET/POST /login/step-up` (`challenge`, `signature`)
   - `POST /logout`
   - `GET/POST /recover` (`email`), `GET/POST /recover/<token>` (`full_name`, `totp_code`, `password`, `password_confirm`)
2. **Catalogue & Newsletter (`routes/catalog.py`, `routes/newsletter.py`):**
   - `GET /products` (`q`, `category`, `min`, `max`, `sort`)
   - `GET /products/<product_id>`
   - `POST /newsletter` (`email`, `next`)
3. **Cart & Coupons (`routes/cart.py`):**
   - `POST /cart/add` (`product_id`, `quantity`, any tampered `price`/`price_cents`)
   - `POST /cart/update` (`product_id`, `quantity`), `POST /cart/remove` (`product_id`)
   - `POST /cart/coupon` (`code`), `POST /cart/coupon/remove` (`code`)
4. **Checkout & Orders (`routes/checkout.py`):**
   - `GET/POST /checkout`
   - `GET/POST /orders/<order_id>/pay`, `POST /orders/<order_id>/cancel`
   - `GET /orders/<order_id>/confirmation` (and any tampered `?order-confirmed=true`)
5. **Account Management (`routes/account.py`):**
   - `POST /account/profile` (`full_name`, `address`, `phone`)
   - `POST /account/password` (`current_password`, `new_password`, `new_password_confirm`)
   - `POST /account/security` (`action`, `code`)
   - `GET /account/orders`, `GET /account/orders/<order_id>`
6. **Admin Panel (`routes/admin.py`):**
   - `GET /admin/users`, `POST /admin/users/<user_id>` (`role`, `credit`, `is_active`, `is_confirmed`)
   - `POST /admin/products/new`, `POST /admin/products/<product_id>/edit`
   - `POST /admin/coupons/new`, `POST /admin/coupons/<code>/edit`
   - `GET /admin/audit` (`event`)

### 2.3 Threat Actors (Attackers)
- **A1 – Unauthenticated external attacker:** Attempts brute-force login, credential stuffing, account enumeration, reflected XSS, or forced browsing to admin/order URLs.
- **A2 – Malicious registered customer:** Attempts to buy expensive items ($1,337.00 jacket) with low credit ($100.00) by tampering with form prices, stacking/alternating coupons, skipping the payment step, or escalating their role to `admin` via over-long `@dontwannacry.com` emails.
- **A3 – Attacker with partial credentials or phished code:** Knows a victim's password or captures a recently used TOTP code; attempts to bypass 2FA via cookie manipulation, replay TOTP codes, spoof browser keystroke/location risk scores, or hijack another account during password recovery.
- **A4 – Cross-site attacker:** Hosts a malicious page that triggers cross-site POST requests (CSRF) or frames SecureShop (clickjacking).

---

## 3. Architectural Defenses
- **Server-side SQLite sessions (`secureshop/sessions.py`):** Unlike Flask's default client-side signed cookie, SecureShop stores all session state (`user_id`, `pending_login`, `cart`, `coupons`, `csrf_token`) in the `sessions` SQLite table. The browser receives only a 256-bit random session ID (`secrets.token_urlsafe(32)`), rotated on login and logout (`session.rotate()`).
- **Integer cents & atomic transactions (`secureshop/db.py`, `secureshop/services/orders.py`):** All money values are stored as integer cents. Payment uses `BEGIN IMMEDIATE` transactions so stock deduction, coupon redemption (`coupon_redemptions`), and store credit deduction (`WHERE store_credit_cents >= ?`) succeed or roll back together.
- **Parameterized SQL everywhere (`secureshop/db.py`):** Every query uses `?` placeholders; dynamic sort columns in `catalog.py` map user keys against a fixed server-side dictionary `SORTS`.
- **Isolated security modules & localhost guard (`secureshop/security/naive.py`):** Each topic lives in its own file with naive and secure branches side by side. If any `SECURESHOP_NAIVE` flag is enabled, `check_bind_host()` and `_only_local_clients()` refuse non-loopback connections.

---

## 4. Complete Security Coverage Matrix

(Identical to [`SECURITY_MATRIX.md`](../SECURITY_MATRIX.md), verified by automated tests in `tests/attacks/`.)

| # | Topic | Attack Scenario in SecureShop | Root Cause | Defense Implemented | Location in Code | Evidence |
|---|---|---|---|---|---|---|
| 1 | Excessive trust in client-side controls (`client_trust`) | Attacker submits `price=1.00` on `/cart/add` to buy the $1,337.00 Heritage Leather Jacket using $100.00 store credit. | Naive mode stores and trusts the client-sent price in the cart session. | Ignore all client-sent price fields; always look up `price_cents` from the `products` table and validate integer quantities (`1..10`). | `secureshop/security/t01_client_trust.py` (`add_to_entry`, `resolve_unit_price_cents`), `secureshop/services/cart.py` | `evidence/t01_client_trust.json` |
| 2 | Flawed enforcement of business rules – coupons (`coupons`) | Attacker alternates `SIGNUP30` and `NEWCUST5` on `/cart/coupon` to stack discounts and reduce a $1,337.00 order to $0.00. | Naive mode only checks whether the new code equals the last applied code, with no per-user redemption check or discount cap. | Unique set of codes per order (max 2), 40% total order discount cap, single-use per code per user enforced atomically in `coupon_redemptions` at payment. | `secureshop/security/t02_coupons.py` (`can_apply_coupon`, `cap_total_discount`, `validate_and_redeem_at_payment`), `secureshop/services/orders.py` | `evidence/t02_coupons.json` |
| 3 | Inconsistent handling of exceptional input (`input`) | Attacker registers with a 264-char email ending in `@dontwannacry.com.evil.com`; naive truncation at 255 chars turns it into `@dontwannacry.com` and grants `admin` role. | Naive mode truncates over-long input after/before validation and derives role from the email domain. | Enforce max length (254) upfront, reject over-long input (never truncate), validate the exact stored value, and always assign `role='customer'` explicitly. | `secureshop/security/t03_input_handling.py` (`parse_registration_email`, `assign_registration_role`), `secureshop/routes/auth.py` | `evidence/t03_input_handling.json` |
| 4 | Insufficient workflow validation (`workflow`) | Attacker creates an order for the $1,337.00 jacket, skips `/orders/<id>/pay`, and requests `/orders/<id>/confirmation?order-confirmed=true` to mark it `PAID`. | Naive mode trusts the `?order-confirmed=true` query parameter and mutates order status on the confirmation GET route. | Server-side state machine (`CREATED -> PAID`), confirmation never mutates state, requires `status == 'PAID'` and session ownership (`user_id`). | `secureshop/security/t04_workflow.py` (`can_view_confirmation`, `can_pay_order`), `secureshop/routes/checkout.py`, `secureshop/services/orders.py` | `evidence/t04_workflow.json` |
| 5 | 2FA broken logic (`twofa`) | Attacker logs in as Alice, changes the `verify` cookie to `catalog@secureshop.test` on `/login/2fa`, and verifies as Catalog Manager (or brute-forces the 4-digit code with no rate limit). | Naive mode stores the 2FA user identity in a client `verify` cookie, uses a 4-digit code, and has no attempt limit. | Pending `user_id` stored only in the server-side SQLite session; 6-digit SHA-256 hashed code with 5-minute expiry; locked for 5 minutes after 5 wrong tries. | `secureshop/security/t05_twofa_logic.py` (`issue_code`, `resolve_pending_user`, `verify_code`), `secureshop/auth_flow.py`, `secureshop/routes/auth.py` | `evidence/t05_twofa_logic.json` |
| 6 | Typing / keystroke anomaly (`keystroke`) | Attacker submits bot-speed keystroke timings (`5 ms` dwell/flight) along with `client_z_score=0.1` and `keystroke_anomaly=false` on `/login` to skip step-up MFA. | Naive mode trusts the browser's self-reported z-score / anomaly flag instead of scoring raw keystroke timings on the server. | Server ignores browser score fields, computes z-score from raw `dwell_ms` and `flight_ms` arrays against the user's enrolled profile, and triggers passkey step-up MFA when `z > 2.5` or data is missing/pasted. | `secureshop/security/t06_keystroke.py` (`evaluate_keystrokes`), `secureshop/static/js/keystroke.js`, `secureshop/routes/auth.py` | `evidence/t06_keystroke.json` |
| 7 | Location, time & passkey (`context`) | Attacker logs in from London (`51.5074, -0.1278`, >50 km from Cairo) while sending `client_lat=30.0444&client_lon=31.2357`, logs in as admin at 03:00 AM, or submits a forged signature on `/login/step-up`. | Naive mode trusts client-sent coordinates, skips the `[8, 22)` time window check, and does not verify the ECDSA signature or consume the passkey challenge. | Server computes Haversine distance (`<= 50 km` of `(30.0444, 31.2357)`), enforces `[8, 22)` hours (blocking admin and requiring step-up for customers), and verifies ECDSA P-256 signature (`cryptography`) over a single-use random challenge. | `secureshop/security/t07_context_passkey.py` (`haversine_km`, `evaluate_context`, `issue_challenge`, `verify_passkey`), `secureshop/routes/auth.py` | `evidence/t07_context_passkey.json` |
| 8 | Password storage & brute-force protection (`passwords`) | Attacker registers with breached password `password123` (stored as unsalted MD5), enumerates accounts via distinct login errors, and brute-forces passwords without rate limiting. | Naive mode uses unsalted MD5, skips weak/breached password checks, reveals whether an email exists, and has no login rate limit. | Argon2id (`argon2-cffi`) salted hashing, offline common/breached password list check, generic login errors, per-account lockout (5 fails) and per-IP rate limit (20 fails -> HTTP 429). | `secureshop/security/t08_passwords.py`, `secureshop/security/ratelimit.py`, `secureshop/routes/auth.py`, `secureshop/routes/account.py` | `evidence/t08_passwords.json` |
| 9 | TOTP replay protection (`totp`) | Attacker captures a valid 6-digit TOTP code for `admin@secureshop.test` and reuses the same code in a second login within the same 30-second window. | Naive mode verifies the HMAC-SHA1 TOTP code without recording which time-step was already used. | Atomically updates `users.totp_last_step` (`WHERE totp_last_step IS NULL OR totp_last_step < matched_step`), rejecting any reuse in the same or earlier window. | `secureshop/security/t09_totp.py` (`verify_totp`), `secureshop/routes/auth.py` | `evidence/t09_totp.json` |
| 10 | Hardened account recovery (`recovery`) | Attacker enumerates emails on `/recover`, requests a reset link for their own account, and submits `email=alice@secureshop.test` in the reset POST form to hijack Alice's password without identity proofing. | Naive mode reveals non-existent emails, trusts a client-submitted `email` form field on reset, skips identity proofing, and leaves active sessions open. | Generic response + rate limit (3 / 15 min), 256-bit single-use SHA-256 hashed token (15-min expiry), target user bound strictly to the token hash, identity proofing (full name + TOTP if enabled), password policy check, and revocation of all existing user sessions. | `secureshop/security/t10_recovery.py` (`check_request_rate`, `perform_reset`), `secureshop/routes/recovery.py` | `evidence/t10_recovery.json` |
| X1 | Extra: CSRF protection (`csrf`) | External site submits a forged `POST /account/profile` without a CSRF token to change the logged-in user's profile. | Naive mode accepts state-changing `POST` requests without verifying a per-session CSRF token. | 256-bit per-session `csrf_token` embedded in all forms via `csrf_input()` and verified in constant time (`secrets.compare_digest`) on every `POST`/`PUT`/`DELETE`/`PATCH` request (rejects with HTTP 403). | `secureshop/security/x01_csrf.py` (`csrf_input`, `check_csrf`), `secureshop/__init__.py` | `evidence/x01_csrf.json` |
| X2 | Extra: Output escaping & CSP against XSS (`xss`) | Attacker sends `/products?q=<script>alert(1)</script>` to execute arbitrary JavaScript in the victim's browser. | Naive mode marks reflected search input with `Markup` (`|safe`) and omits `Content-Security-Policy`. | All user values remain plain strings so Jinja2 auto-escapes `< > & " '`, plus `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` on every response. | `secureshop/security/x02_xss_output.py` (`format_search_query`, `apply_csp_header`), `secureshop/routes/catalog.py`, `secureshop/__init__.py` | `evidence/x02_xss_output.json` |
| X3 | Extra: Secure session cookie flags & headers (`cookies`) | Script or framing attack tries to read `document.cookie` or embed the shop in a clickjacking iframe. | Naive mode sets the session cookie without `HttpOnly` or `SameSite` and omits defensive headers. | Session cookie always sets `HttpOnly=True`, `SameSite=Lax`, and `Secure=True` (when `--https` is enabled); responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy`. | `secureshop/security/x03_cookies_headers.py` (`cookie_flags`, `apply_security_headers`), `secureshop/sessions.py`, `secureshop/__init__.py` | `evidence/x03_cookies_headers.json` |

