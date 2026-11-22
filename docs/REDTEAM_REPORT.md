# SecureShop – Red Team Penetration Test Report (DRAFT)

> **Status:** **DRAFT – to be confirmed by the Red Team.**
> Manual penetration testing by the Red Team has not been run yet. All automated self-test results are recorded separately in [`docs/ATTACK_EVIDENCE_REPORT.md`](ATTACK_EVIDENCE_REPORT.md) and [`evidence/`](../evidence/). During the fixed Red Team testing window, the Red Team will fill in the actual manual test results below.

---

## Finding RT-01: Client-Side Price Manipulation in Cart *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /cart/add`, `POST /cart/update`
- **Planned test (what to try):** Submit a modified `price=1.00` field when adding Product ID 1 (Heritage Leather Jacket, $1,337.00) to the cart, then proceed to checkout.
- **Request template:**
  ```http
  POST /cart/add HTTP/1.1
  Content-Type: application/x-www-form-urlencoded

  product_id=1&quantity=1&price=1.00&csrf_token=<token>
  ```
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t01_client_trust.py` (`add_to_entry`, `resolve_unit_price_cents`)

---

## Finding RT-02: Alternating Coupon Stacking Bypass *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /cart/coupon`, `POST /orders/<order_id>/pay`
- **Planned test (what to try):** Alternate `SIGNUP30` and `NEWCUST5` multiple times on `/cart/coupon`, or reuse a redeemed coupon on a second order.
- **Request template:**
  ```http
  POST /cart/coupon HTTP/1.1
  Content-Type: application/x-www-form-urlencoded

  code=SIGNUP30&csrf_token=<token>
  ```
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t02_coupons.py` (`can_apply_coupon`, `cap_total_discount`, `validate_and_redeem_at_payment`)

---

## Finding RT-03: Over-Long Email Truncation & Domain-Based Admin Escalation *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /register`
- **Planned test (what to try):** Register with a 264-character email ending in `@dontwannacry.com.evil.com` (238 `a`'s + `@dontwannacry.com.evil.com`), or pass `role=admin` in the registration form body.
- **Request template:**
  ```http
  POST /register HTTP/1.1
  Content-Type: application/x-www-form-urlencoded

  full_name=Mallory&email=aaa...[238 a's]...@dontwannacry.com.evil.com&password=Silver-Cloud-2026!&password_confirm=Silver-Cloud-2026!&csrf_token=<token>
  ```
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t03_input_handling.py` (`parse_registration_email`, `assign_registration_role`)

---

## Finding RT-04: Order Confirmation Workflow Bypass *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `GET /orders/<order_id>/confirmation?order-confirmed=true`
- **Planned test (what to try):** Create an unpaid (`CREATED`) order via `POST /checkout`, skip `POST /orders/<order_id>/pay`, and request the confirmation URL directly.
- **Request template:**
  ```http
  GET /orders/<order_id>/confirmation?order-confirmed=true HTTP/1.1
  ```
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t04_workflow.py` (`can_view_confirmation`, `can_pay_order`)

---

## Finding RT-05: 2FA Account Takeover via `verify` Cookie & Brute Force *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `GET /login/2fa`, `POST /login/2fa`
- **Planned test (what to try):** Log in as a normal user, set a `verify=catalog@secureshop.test` cookie on `/login/2fa`, or submit more than 5 wrong 2FA codes.
- **Request template:**
  ```http
  POST /login/2fa HTTP/1.1
  Cookie: secureshop_session=<sid>; verify=catalog@secureshop.test
  Content-Type: application/x-www-form-urlencoded

  code=000000&csrf_token=<token>
  ```
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t05_twofa_logic.py` (`issue_code`, `resolve_pending_user`, `verify_code`)

---

## Finding RT-06: Client-Side Keystroke Score Spoofing *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /login`
- **Planned test (what to try):** Paste a password or send bot keystroke timings (`5 ms` dwell/flight) together with `client_z_score=0.1&keystroke_anomaly=false`.
- **Request template:**
  ```http
  POST /login HTTP/1.1
  Content-Type: application/x-www-form-urlencoded

  email=alice@secureshop.test&password=Alice-Shop-2026!&keystroke_json={"dwell_ms":[5,5,5,5,5],"flight_ms":[5,5,5,5]}&client_z_score=0.1&keystroke_anomaly=false&csrf_token=<token>
  ```
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t06_keystroke.py` (`evaluate_keystrokes`)

---

## Finding RT-07: Location Spoofing, Nighttime Admin Login & Forged Passkey Signature *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /login`, `POST /login/step-up`
- **Planned test (what to try):** Log in from >50 km away (`X-Simulated-Location: 51.5074,-0.1278`) while sending `client_lat=30.0444&client_lon=31.2357`, log in as admin outside `[8, 22)` (`X-Simulated-Hour: 3`), or submit a forged/replayed passkey signature on `/login/step-up`.
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t07_context_passkey.py` (`haversine_km`, `evaluate_context`, `verify_passkey`)

---

## Finding RT-08: Weak Password Policy, Account Enumeration & Login Brute Force *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /register`, `POST /login`, `POST /account/password`
- **Planned test (what to try):** Try registering with `password123`, compare login error messages for existing vs non-existing emails, and send more than 5 wrong password attempts.
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t08_passwords.py` (`store_password_hash`, `check_password_policy`, `check_login_allowed`)

---

## Finding RT-09: Same-Window TOTP Code Replay *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /login/2fa`
- **Planned test (what to try):** Log in with a valid 6-digit TOTP code and immediately try to reuse the same code in a second login within the same 30-second window.
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t09_totp.py` (`verify_totp`)

---

## Finding RT-10: Password Recovery Account Takeover via Form `email` Field *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Target endpoint:** `POST /recover`, `POST /recover/<token>`
- **Planned test (what to try):** Request a reset token for one account and submit `email=alice@secureshop.test` with a wrong full name on `POST /recover/<token>`.
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Location:** `secureshop/security/t10_recovery.py` (`check_request_rate`, `perform_reset`)

---

## Findings RT-X1, RT-X2, RT-X3: CSRF, Reflected XSS, and Cookie Flags *(DRAFT - to be confirmed by the Red Team)*
- **Status:** DRAFT - to be confirmed by the Red Team
- **Planned tests (what to try):**
  - **RT-X1 (CSRF):** Submit `POST /account/profile` without a `csrf_token`.
  - **RT-X2 (XSS):** Request `GET /products?q=<script>alert(1)</script>` and inspect HTML escaping and the `Content-Security-Policy` header.
  - **RT-X3 (Cookies & Headers):** Inspect `Set-Cookie` flags (`HttpOnly`, `SameSite=Lax`, `Secure`) and `X-Frame-Options` / `X-Content-Type-Options` headers.
- **Manual Red Team Result:** *[Not yet tested by a person — to be filled in by the Red Team]*
- **Severity:** *[To be assigned by the Red Team]*
- **Blue Team Defense Locations:** `secureshop/security/x01_csrf.py`, `secureshop/security/x02_xss_output.py`, `secureshop/security/x03_cookies_headers.py`

