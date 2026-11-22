# SecureShop (CET431 Software Security – Phase 1)

SecureShop is a small e-commerce web application built with **Python Flask**, **SQLite**, and plain **HTML/CSS/JS** (Jinja2 templates, no CSS framework). Every security topic from the course has both a **secure** implementation (on by default) and a **naive (vulnerable)** implementation (enabled only on `127.0.0.1` via `SECURESHOP_NAIVE` for local attack demonstrations).

---

## 1. Requirements & Setup (Windows 10 / 11)

- **Python version tested:** `Python 3.14.4` (works with Python 3.11+)
- **Third-party libraries:** listed with exact versions and licences in [LIBRARIES.md](LIBRARIES.md).

### Install and start (PowerShell)
```powershell
# 1. Create a virtual environment (first time only)
python -m venv .venv

# 2. Install required packages
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. Start SecureShop on http://127.0.0.1:5000
.\.venv\Scripts\python.exe run.py
```

Useful launcher flags for `run.py`:
- `.\.venv\Scripts\python.exe run.py --reset-db` — recreate the SQLite database with fresh seed data.
- `.\.venv\Scripts\python.exe run.py --https` — run with a self-signed TLS certificate (`https://127.0.0.1:5000`) and enable the `Secure` session cookie flag.
- `.\.venv\Scripts\python.exe run.py --prod` — disable development-only routes (`/dev/inbox` returns HTTP 404).

---

## 2. Test Accounts & Demo Seed Data

Seeded by [`secureshop/seed.py`](secureshop/seed.py):

| Role | Email | Password | 2FA Method | Store Credit |
|---|---|---|---|---|
| **Normal user** (`customer`) | `alice@secureshop.test` | `Alice-Shop-2026!` | Email code (see console or `/dev/inbox`) | **$100.00** |
| **Admin** (`admin`) | `admin@secureshop.test` | `Admin-Shop-2026!` | TOTP secret: `JBSWY3DPEHPK3PXP` *(Demo account only)* | $0.00 |
| **Catalog manager** (`catalog_manager`) | `catalog@secureshop.test` | `Catalog-Shop-2026!` | Email code | $0.00 |
| **Marketing** (`marketing`) | `marketing@secureshop.test` | `Marketing-Shop-2026!` | Email code | $0.00 |

- **Passkey step-up MFA:** Alice and Admin are enrolled with the deterministic demo ECDSA P-256 public key (`DEMO_PUBLIC_PEM` in [`secureshop/security/t07_context_passkey.py`](secureshop/security/t07_context_passkey.py)). In dev mode, `/login/step-up` displays the valid Base64 ECDSA signature for the current one-time challenge so you can test passkey step-up in the browser.
- **Products:** 8 products, including **Heritage Leather Jacket ($1,337.00)** (more than Alice's $100.00 store credit) and 7 everyday items ($6.00 – $24.00).
- **Coupons:** `NEWCUST5` ($5.00 off) and `SIGNUP30` (30% off, also issued when signing up for the newsletter at `/newsletter`).

---

## 3. Turning Naive (Vulnerable) Flags On

By default, `SECURESHOP_NAIVE` is empty and **all defenses are active**.
For local testing on `127.0.0.1`, set `SECURESHOP_NAIVE` to one or more comma-separated topic names (or `all`). The server refuses to start in naive mode on any non-local address, rejects non-loopback clients, and shows a red warning banner on every page.

```powershell
# Example: enable naive mode for Topic 1 (client_trust) and Topic 2 (coupons)
$env:SECURESHOP_NAIVE = "client_trust,coupons"
.\.venv\Scripts\python.exe run.py --reset-db

# Example: return to full secure mode
Remove-Item Env:SECURESHOP_NAIVE
.\.venv\Scripts\python.exe run.py --reset-db
```

| Flag Name | Topic | Security Module |
|---|---|---|
| `client_trust` | 1. Excessive trust in client-side controls | [`secureshop/security/t01_client_trust.py`](secureshop/security/t01_client_trust.py) |
| `coupons` | 2. Flawed enforcement of business rules (coupons) | [`secureshop/security/t02_coupons.py`](secureshop/security/t02_coupons.py) |
| `input` | 3. Inconsistent handling of exceptional input | [`secureshop/security/t03_input_handling.py`](secureshop/security/t03_input_handling.py) |
| `workflow` | 4. Insufficient workflow validation | [`secureshop/security/t04_workflow.py`](secureshop/security/t04_workflow.py) |
| `twofa` | 5. 2FA broken logic | [`secureshop/security/t05_twofa_logic.py`](secureshop/security/t05_twofa_logic.py) |
| `keystroke` | 6. Typing / keystroke anomaly detection | [`secureshop/security/t06_keystroke.py`](secureshop/security/t06_keystroke.py) |
| `context` | 7. Location (Haversine), time window & passkey | [`secureshop/security/t07_context_passkey.py`](secureshop/security/t07_context_passkey.py) |
| `passwords` | 8. Password storage & brute-force protection | [`secureshop/security/t08_passwords.py`](secureshop/security/t08_passwords.py) |
| `totp` | 9. TOTP replay protection | [`secureshop/security/t09_totp.py`](secureshop/security/t09_totp.py) |
| `recovery` | 10. Hardened account recovery | [`secureshop/security/t10_recovery.py`](secureshop/security/t10_recovery.py) |
| `csrf` | Extra X1. CSRF tokens on state-changing forms | [`secureshop/security/x01_csrf.py`](secureshop/security/x01_csrf.py) |
| `xss` | Extra X2. Output escaping & CSP against XSS | [`secureshop/security/x02_xss_output.py`](secureshop/security/x02_xss_output.py) |
| `cookies` | Extra X3. Secure session cookie flags & headers | [`secureshop/security/x03_cookies_headers.py`](secureshop/security/x03_cookies_headers.py) |

---

## 4. Running the Automated Tests & Reproducing Evidence

Every test starts its own server subprocess on a random free port with a fresh temporary SQLite database:

```powershell
# Run all feature + attack tests and write JSON evidence to evidence/
.\.venv\Scripts\python.exe -m pytest -v

# Or run the evidence collector script
.\.venv\Scripts\python.exe tools/collect_evidence.py
```

---

## 5. One-Page Architecture Overview

```
Browser (HTML/CSS/JS)
   │  HTTP request + random session ID cookie (HttpOnly, SameSite=Lax)
   ▼
Flask App Factory (secureshop/__init__.py)
   ├─► Before-request guards:
   │     • naive._only_local_clients()   (blocks non-localhost in naive mode)
   │     • authz.load_current_user()     (loads g.user from server-side session)
   │     • x01_csrf.check_csrf()         (verifies 256-bit CSRF token on POST/PUT/DELETE/PATCH)
   │
   ├─► Blueprints (secureshop/routes/):
   │     • auth.py        (/register, /confirm/<token>, /login, /login/2fa, /login/step-up, /logout)
   │     • recovery.py    (/recover, /recover/<token>)
   │     • catalog.py     (/, /products, /products/<id>)
   │     • cart.py        (/cart, /cart/add, /cart/update, /cart/remove, /cart/coupon)
   │     • checkout.py    (/checkout, /orders/<id>/pay, /orders/<id>/confirmation, /orders/<id>/cancel)
   │     • account.py     (/account, /account/profile, /account/password, /account/security, /account/orders)
   │     • admin.py       (/admin, /admin/users, /admin/products, /admin/coupons, /admin/audit)
   │     • newsletter.py  (/newsletter -> issues SIGNUP30)
   │     • dev.py         (/dev/inbox, /dev/inbox.json -> 404 when not in dev mode)
   │
   ├─► Services (secureshop/services/) & Security Modules (secureshop/security/):
   │     • cart.py, coupons.py, orders.py (business logic; integer cents; BEGIN IMMEDIATE transactions)
   │     • t01..t10, x01..x03 (one module per topic; naive vs secure selected by is_naive())
   │     • ratelimit.py (SQLite rate limits & lockouts), audit.py (DB audit_log + logs/security.log)
   │
   └─► SQLite Database (secureshop/db.py + schema.sql):
         Parameterized queries (?) only; stores users, sessions, products, coupons,
         coupon_redemptions, orders, order_items, order_coupons, email_tokens,
         twofa_codes, passkey_challenges, rate_limits, audit_log, dev_outbox.
```

### Related Project Documents
- [SECURITY_MATRIX.md](SECURITY_MATRIX.md) — Complete Security Coverage Matrix.
- [docs/SECURITY_DESIGN_REPORT.md](docs/SECURITY_DESIGN_REPORT.md) — Threat model, architecture, and design report draft.
- [docs/ATTACK_EVIDENCE_REPORT.md](docs/ATTACK_EVIDENCE_REPORT.md) — Naive vs. secure test evidence report.
- [docs/REDTEAM_REPORT.md](docs/REDTEAM_REPORT.md) — Red Team penetration test report draft.
- [docs/INSTRUCTOR_QA.md](docs/INSTRUCTOR_QA.md) — Simple English (A2) Q&A guide for every topic.
- [docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md) — System architecture and Mermaid diagrams.

---

## 6. Red Team Guide

> **Note about naive mode:** The naive code in `secureshop/security/` is an intentional weak version written by our team right next to the secure version, selected by `SECURESHOP_NAIVE`. It is **not** an old or broken version of the site. We built both side by side so we can prove every attack works against the naive logic and fails against our secure logic.

### 6.1 Rules of Engagement
1. **Attack only our own SecureShop site.** Never test other teams' websites, university servers, or real websites on the internet.
2. **Test only on `127.0.0.1` (`localhost`)** during self-testing, and only inside the course environment during the agreed Red vs. Blue time window.
3. **Never run denial-of-service floods** or attacks outside the application scope.

### 6.2 Setup for Manual Testing & Burp Suite
Always stop the running server (`Ctrl + C` in the PowerShell window) before starting a new one, and always pass `--reset-db` at the start of a test session so you begin with a clean database (`instance/secureshop.db`).

```powershell
# Start in SECURE mode (default) with a fresh database
Remove-Item Env:SECURESHOP_NAIVE -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe run.py --reset-db

# Start in NAIVE mode for one topic (example: client_trust) with a fresh database
$env:SECURESHOP_NAIVE = "client_trust"
.\.venv\Scripts\python.exe run.py --reset-db

# Start in NAIVE mode for several topics at once
$env:SECURESHOP_NAIVE = "twofa,passwords,totp"
.\.venv\Scripts\python.exe run.py --reset-db
```

**Setting up Burp Suite Community Edition:**
1. Open Burp Suite → **Proxy** → **Proxy settings** → confirm the listener is on `127.0.0.1:8080`.
2. Click **Open browser** inside Burp (or set your browser's HTTP proxy to `127.0.0.1` port `8080`).
3. Visit `http://127.0.0.1:5000`.
4. In **Proxy → HTTP history**, right-click any request and choose:
   - **Send to Repeater** (`Ctrl + R`) to edit form fields, cookies, or headers and send the request again.
   - **Send to Intruder** (`Ctrl + I`) to test many values (for example, brute-forcing 2FA codes or login passwords).

### 6.3 The Two Steps of Testing

#### Step 1: Self-Test (Naive vs. Secure for Every Matrix Row)
For each row in [`SECURITY_MATRIX.md`](SECURITY_MATRIX.md):
1. Start the server with that topic's naive flag (`$env:SECURESHOP_NAIVE = "<flag>"`) and `--reset-db`.
2. Run the attack by hand in Burp Suite / browser and save the request and response showing the attack **works**.
3. Stop the server (`Ctrl + C`), remove the flag (`Remove-Item Env:SECURESHOP_NAIVE`), and start `run.py --reset-db` in secure mode.
4. Repeat the exact same request and save the response showing the attack **fails**.

| # | Topic | Naive Flag (`SECURESHOP_NAIVE`) | One-Line Attack Idea | Expected Naive Result | Expected Secure Result |
|---|---|---|---|---|---|
| 1 | Client-side trust | `client_trust` | In Burp Repeater, add `&price=1.00` to `POST /cart/add` for Product ID 1 ($1,337.00 jacket) and check out as Alice ($100.00 credit). | Cart shows `$1.00` and order is `PAID`. | Server uses `$1,337.00` from SQLite; payment fails (not enough credit). |
| 2 | Coupons business rules | `coupons` | Alternate `POST /cart/coupon` with `code=SIGNUP30` and `code=NEWCUST5` 4 times on the $1,337.00 jacket. | Total drops to `$0.00` and order is `PAID`. | Duplicate codes rejected, max 2 coupons, 40% discount cap, 1 use per user. |
| 3 | Exceptional input | `input` | Send `POST /register` with 238 `a`'s + `@dontwannacry.com.evil.com` (264 chars), confirm, log in, and open `GET /admin/users`. | Cut at 255 chars to `@dontwannacry.com`; gets `admin` role (HTTP 200). | Rejected at registration (`> 254` chars); role is always `customer`. |
| 4 | Workflow validation | `workflow` | Create an order for Product 1 via `POST /checkout`, skip `/orders/<id>/pay`, and open `GET /orders/<id>/confirmation?order-confirmed=true`. | Unpaid order is marked `PAID` and receipt is shown. | Confirmation ignores query param and redirects back to `/orders/<id>/pay`. |
| 5 | 2FA broken logic | `twofa` | Log in as Alice, change cookie `verify=catalog@secureshop.test` on `GET /login/2fa`, or send 6 wrong codes on `POST /login/2fa`. | Logs in as Catalog Manager; wrong codes never lock. | `verify` cookie ignored (user ID stays in server session); locks after 5 wrong tries. |
| 6 | Keystroke anomaly | `keystroke` | On `POST /login`, send bot timings `keystroke_json={"dwell_ms":[5,5,5,5,5],"flight_ms":[5,5,5,5]}` with `&client_z_score=0.1&keystroke_anomaly=false`. | Trusts browser score and skips `/login/step-up`. | Server calculates $z > 2.5$ and forces passkey step-up at `/login/step-up`. |
| 7 | Location, time & passkey | `context` | Log in with header `X-Simulated-Location: 51.5074,-0.1278` and form `client_lat=30.0444&client_lon=31.2357`, or log in as admin with `X-Simulated-Hour: 3`, or send `signature=FORGED` on `/login/step-up`. | Trusts client coordinates, allows 03:00 AM admin login, accepts forged passkey. | Haversine $> 50\text{ km}$ forces step-up, admin blocked at night (403), forged/reused passkey rejected. |
| 8 | Passwords & brute force | `passwords` | Register with `password123`, compare `/login` errors for unknown vs known email, and send 6 wrong passwords in Burp Intruder. | `password123` accepted (saved as MD5), reveals if email exists, no 429 lockout. | Weak password rejected, generic login error, locked with HTTP 429 after 5 wrong tries. |
| 9 | TOTP replay | `totp` | Log in as `admin@secureshop.test` with a valid 6-digit TOTP code, log out, and reuse the same code within 30 seconds. | Second login with the same TOTP code succeeds. | Second login is blocked (`totp_last_step` already used). |
| 10 | Account recovery | `recovery` | Request a reset link for `catalog@secureshop.test` on `POST /recover`, then on `POST /recover/<token>` change hidden `email=alice@secureshop.test` with a wrong full name. | Overwrites Alice's password; `/recover` also reveals unknown emails. | Reset is bound to token SHA-256 hash, requires full name (+ TOTP if enabled), revokes old sessions. |
| X1 | CSRF protection | `csrf` | In Burp Repeater, remove `csrf_token` from `POST /account/profile` (`full_name=Hacked`). | Profile is changed (HTTP 200). | Blocked with HTTP 403 Forbidden. |
| X2 | XSS & CSP | `xss` | Open `GET /products?q=<script>alert(1)</script>`. | Raw `<script>` tag in HTML and no `Content-Security-Policy` header. | Escaped as `&lt;script&gt;...` and `Content-Security-Policy` header is present. |
| X3 | Cookie flags & headers | `cookies` | Inspect `Set-Cookie` and headers on `POST /cart/add`. | No `HttpOnly`, no `SameSite`, no `X-Frame-Options`. | `HttpOnly; SameSite=Lax`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`. |

#### Step 2: Red vs. Blue Penetration Test (Fixed Time Window)
During the live Red vs. Blue session, the server runs in **secure mode only** (no `SECURESHOP_NAIVE` flags). Your goal is to try unexpected inputs and **unexpected sequences of actions** across all features to see if any defense has a gap not covered by the automated tests.

### 6.4 Attack Ideas by Feature (Try Unexpected Sequences!)

- **Registration & Login (`POST /register`, `GET /confirm/<token>`, `POST /confirm/resend`, `POST /login`):**
  - Try null bytes, control characters, Unicode look-alike emails, spaces around emails, or SQL characters (`' OR 1=1--`).
  - Try logging in *before* clicking `/confirm/<token>`, clicking the same confirmation link twice, or sending `role=admin` / `store_credit_cents=999999` in the registration form body.
  - Check if `next=https://evil.example` on `/login?next=...` causes an open redirect after login.
- **Login Brute Force (`POST /login`):**
  - Use Burp Intruder to send 6 wrong passwords for `alice@secureshop.test` (checks per-account lockout), or 21 wrong logins across different emails (checks per-IP rate limit → HTTP 429).
- **2FA & TOTP (`GET /login/2fa`, `POST /login/2fa`):**
  - After password login, try opening `/checkout`, `/account`, or `/admin` directly *before* finishing `/login/2fa`.
  - Try adding a `verify=admin@secureshop.test` cookie, sending 6 wrong codes, or replaying the same TOTP code in two browser tabs at the same time.
- **Keystroke, Location, Time & Passkey (`POST /login`, `GET/POST /login/step-up`):**
  - Remove `keystroke_json` completely, send empty arrays `{"dwell_ms":[],"flight_ms":[]}` (simulating a pasted password), or send negative/huge numbers (`-50` or `999999`).
  - Send `X-Simulated-Location: 0,0` or `X-Simulated-Hour: 23`.
  - On `/login/step-up`, try using a valid signature from Challenge A on Challenge B, or submitting the same valid `(challenge, signature)` pair twice.
- **Product Search & Filters (`GET /products`, `GET /products/<id>`):**
  - Test `q`, `category`, `min`, `max`, and `sort` with `<script>alert(1)</script>`, SQL wildcards (`%`, `_`, `\`), negative prices (`min=-10`), huge prices, or non-numeric product IDs (`/products/999999`, `/products/abc`).
- **Cart (`GET /cart`, `POST /cart/add`, `POST /cart/update`, `POST /cart/remove`):**
  - Try `quantity=0`, `quantity=-5`, `quantity=11` (above `MAX_QTY_PER_LINE = 10`), `quantity=9999` (above stock), or adding more than 20 different products.
  - Try adding items to a cart while logged out, then logging in as Alice to see how the cart merges.
- **Coupons & Newsletter (`POST /cart/coupon`, `POST /cart/coupon/remove`, `POST /newsletter`):**
  - Apply `NEWCUST5` while logged out, log in as Alice (who already used `NEWCUST5` on a past order), and try to pay for the new order.
  - Try applying the same coupon in lowercase (`newcust5`), applying 3 coupons, or signing up the same email twice on `/newsletter`.
- **Checkout & Order Workflow (`GET/POST /checkout`, `GET/POST /orders/<id>/pay`, `GET /orders/<id>/confirmation`, `POST /orders/<id>/cancel`):**
  - **Skip steps:** Create an order (`CREATED`) and go straight to `/orders/<id>/confirmation`.
  - **Repeat steps:** Pay for an order, then send `POST /orders/<id>/pay` a second time to see if credit or stock is taken twice.
  - **Reorder steps:** Cancel an order via `POST /orders/<id>/cancel`, then try to pay for that cancelled order via `POST /orders/<id>/pay`.
  - **Change cart mid-checkout:** Create an order (`CREATED`), go back to `/cart` in another tab, add the $1,337.00 jacket, and pay for the first order.
  - **Race condition:** Send two `POST /orders/<id>/pay` requests at the exact same millisecond in Burp Repeater ("Send group in parallel").
  - **IDOR (other users' orders):** Copy Alice's `order_id`, log in as another user (or `catalog@secureshop.test`), and try to open `/orders/<order_id>/pay`, `/orders/<order_id>/confirmation`, or `/account/orders/<order_id>`.
- **Account Page (`GET/POST /account/profile`, `GET/POST /account/password`, `GET/POST /account/security`):**
  - Change Alice's password in Browser A while Alice is also logged in on Browser B, then check if Browser B's session was logged out.
  - Try disabling TOTP while logged in as `admin@secureshop.test` (`action=disable_totp` on `POST /account/security`).
- **Admin Panel (`GET /admin`, `GET/POST /admin/users/<id>`, `GET/POST /admin/products/*`, `GET/POST /admin/coupons/*`, `GET /admin/audit`):**
  - Test **every role against every admin route**:
    - As `customer` (`alice@secureshop.test`): all `/admin/*` routes must return 403.
    - As `catalog_manager` (`catalog@secureshop.test`): `/admin/products` works (200), but `/admin/users`, `/admin/coupons`, and `/admin/audit` must return 403.
    - As `marketing` (`marketing@secureshop.test`): `/admin/coupons` works (200), but `/admin/users`, `/admin/products`, and `/admin/audit` must return 403.
    - As `admin` (`admin@secureshop.test`): try `POST /admin/users/2` to give yourself `$500.00` store credit or change your own role to `customer` (separation of duties must block it).
- **Account Recovery (`GET/POST /recover`, `GET/POST /recover/<token>`):**
  - Request 4 reset links in a row for the same email (rate limit check → HTTP 429).
  - Use a valid reset token with the wrong `full_name`, or for `admin@secureshop.test` without a valid `totp_code`, or try to use the same reset link a second time after resetting the password.
- **CSRF, XSS, Cookie Flags & Dev Inbox (`--prod`):**
  - Test `POST` requests without `csrf_token` or with another session's `csrf_token` across `/cart/add`, `/checkout`, `/orders/<id>/pay`, `/account/password`, and `/admin/users/<id>`.
  - Start the server with `.\.venv\Scripts\python.exe run.py --prod` and verify that `GET /dev/inbox` and `GET /dev/inbox.json` return **HTTP 404**.

### 6.5 Finding Template (Copy into `docs/REDTEAM_REPORT.md`)

Use this exact template for every manual finding in [`docs/REDTEAM_REPORT.md`](docs/REDTEAM_REPORT.md):

```markdown
## Finding RT-XX: <Short Title>
- **Status:** <Open | Fixed | Retested & Confirmed>
- **Topic:** <Topic number and name from SECURITY_MATRIX.md>
- **Severity:** <Low | Medium | High | Critical>
- **Found by:** <GitHub username>
- **What was tried:** <1-3 sentences explaining the sequence of actions and input>
- **Exact HTTP Request:**
  ```http
  POST /path HTTP/1.1
  Host: 127.0.0.1:5000
  Cookie: secureshop_session=<redacted>
  Content-Type: application/x-www-form-urlencoded

  field1=value1&field2=value2
  ```
- **Result Observed:** <Exact HTTP status code and what happened on the page or in SQLite>
- **Evidence File / Screenshot:** `evidence/<filename>`
- **Blue Team Fix & Code Location:** <File and function in `secureshop/` where the fix is implemented>
```

### 6.6 How to Report & Where the Automated Evidence Lives
1. **Manual findings:** Put every manual test result in [`docs/REDTEAM_REPORT.md`](docs/REDTEAM_REPORT.md) using the template above. Only remove the `DRAFT` label on a finding after a person on the Red Team has really tested it and saved the evidence or screenshot in `evidence/`.
2. **Automated evidence:** The 13 automated naive-vs-secure JSON evidence files (`t01_client_trust.json` through `x03_cookies_headers.json`) live in the [`evidence/`](evidence/) folder and are summarized in [`docs/ATTACK_EVIDENCE_REPORT.md`](docs/ATTACK_EVIDENCE_REPORT.md). You can regenerate and verify all 13 files at any time with one command:
   ```powershell
   .\.venv\Scripts\python.exe tools/collect_evidence.py
   ```

