# SecureShop – Attack Evidence Report (Phase 1)

All evidence below is generated automatically by running `.\.venv\Scripts\python.exe -m pytest -v` (or `.\.venv\Scripts\python.exe tools/collect_evidence.py`), which starts a real SecureShop server in **naive** mode and **secure** mode for each topic and writes the JSON evidence files in [`evidence/`](../evidence/).

---

## Topic 1: Excessive Trust in Client-Side Controls (`client_trust`)
- **Test script:** [`tests/attacks/test_group_a.py`](../tests/attacks/test_group_a.py) (`test_t01_client_trust`)
- **Attack request:** `POST /cart/add` with `product_id=1&quantity=1&price=1.00` (Product 1 is Heritage Leather Jacket, DB price `$1,337.00`; Alice has `$100.00` store credit), followed by `POST /checkout` and `POST /orders/<id>/pay`.
- **Recorded evidence ([`evidence/t01_client_trust.json`](../evidence/t01_client_trust.json)):**
  - **Naive (`SECURESHOP_NAIVE=client_trust`):** `{"cart_has_1_dollar": true, "paid": true, "status_code": 200}` — attack succeeds; jacket is bought for $1.00.
  - **Secure (default):** `{"cart_has_1_dollar": false, "paid": false, "status_code": 200}` — attack fails; server uses $1,337.00 from SQLite and blocks payment for insufficient store credit.

## Topic 2: Flawed Enforcement of Business Rules – Coupons (`coupons`)
- **Test script:** [`tests/attacks/test_group_a.py`](../tests/attacks/test_group_a.py) (`test_t02_coupons`)
- **Attack request:** Add `$1,337.00` jacket to cart, then alternate `POST /cart/coupon` with `code=SIGNUP30` and `code=NEWCUST5` 4 times each, then check out and pay.
- **Recorded evidence ([`evidence/t02_coupons.json`](../evidence/t02_coupons.json)):**
  - **Naive (`SECURESHOP_NAIVE=coupons`):** `{"total_zero": true, "paid": true}` — attack succeeds; order total drops to `$0.00` and is paid.
  - **Secure (default):** `{"total_zero": false, "paid": false}` — attack fails; duplicate codes are rejected, total discount is capped at 40%, and payment fails.

## Topic 3: Inconsistent Handling of Exceptional Input (`input`)
- **Test script:** [`tests/attacks/test_group_a.py`](../tests/attacks/test_group_a.py) (`test_t03_input_handling`)
- **Attack request:** `POST /register` with a 264-character email `("a" * 238) + "@dontwannacry.com.evil.com"`, confirm account, log in, and request `GET /admin/users`.
- **Recorded evidence ([`evidence/t03_input_handling.json`](../evidence/t03_input_handling.json)):**
  - **Naive (`SECURESHOP_NAIVE=input`):** `{"registered": true, "admin_users_status": 200, "got_admin": true}` — attack succeeds; truncation at 255 characters leaves `@dontwannacry.com` and grants `admin` role.
  - **Secure (default):** `{"registered": false, "admin_users_status": null, "got_admin": false}` — attack fails; over-long email (>254) is rejected upfront and roles are never derived from the email domain.

## Topic 4: Insufficient Workflow Validation (`workflow`)
- **Test script:** [`tests/attacks/test_group_a.py`](../tests/attacks/test_group_a.py) (`test_t04_workflow`)
- **Attack request:** Create a `CREATED` order for the `$1,337.00` jacket via `POST /checkout`, skip `POST /orders/<id>/pay`, and request `GET /orders/<id>/confirmation?order-confirmed=true`.
- **Recorded evidence ([`evidence/t04_workflow.json`](../evidence/t04_workflow.json)):**
  - **Naive (`SECURESHOP_NAIVE=workflow`):** `{"confirmed_without_paying": true, ...}` — attack succeeds; unpaid order is marked `PAID`.
  - **Secure (default):** `{"confirmed_without_paying": false, ...}` — attack fails; user is redirected back to `/orders/<id>/pay`.

## Topic 5: 2FA Broken Logic (`twofa`)
- **Test script:** [`tests/attacks/test_group_b.py`](../tests/attacks/test_group_b.py) (`test_t05_twofa_logic`)
- **Attack request:** Log in as Alice, tamper cookie `verify=catalog@secureshop.test` on `/login/2fa` to switch account, and test 6 wrong 2FA codes.
- **Recorded evidence ([`evidence/t05_twofa_logic.json`](../evidence/t05_twofa_logic.json)):**
  - **Naive (`SECURESHOP_NAIVE=twofa`):** `{"has_verify_cookie": true, "switched_user_via_cookie": true, "locked_after_wrong_tries": false}` — attack succeeds.
  - **Secure (default):** `{"has_verify_cookie": false, "switched_user_via_cookie": false, "locked_after_wrong_tries": true}` — attack fails; pending user stays in server session and 2FA locks after 5 wrong tries.

## Topic 6: Typing / Keystroke Anomaly (`keystroke`)
- **Test script:** [`tests/attacks/test_group_c.py`](../tests/attacks/test_group_c.py) (`test_t06_keystroke`)
- **Attack request:** `POST /login` with bot keystroke timings (`5 ms` dwell and flight) plus spoofed `client_z_score=0.1&keystroke_anomaly=false`.
- **Recorded evidence ([`evidence/t06_keystroke.json`](../evidence/t06_keystroke.json)):**
  - **Naive (`SECURESHOP_NAIVE=keystroke`):** `{"bypassed_step_up": true, "redirected_to_step_up": false}` — attack succeeds.
  - **Secure (default):** `{"bypassed_step_up": false, "redirected_to_step_up": true}` — attack fails; server computes $z > 2.5$ and forces passkey step-up at `/login/step-up`.

## Topic 7: Location, Time & Passkey (`context`)
- **Test script:** [`tests/attacks/test_group_c.py`](../tests/attacks/test_group_c.py) (`test_t07_context_passkey`)
- **Attack request:** (1) Admin login at 03:00 AM (`X-Simulated-Hour: 3`); (2) Customer login from London (`X-Simulated-Location: 51.5074,-0.1278`) while form sends `client_lat=30.0444&client_lon=31.2357`; (3) Forged signature `signature=FORGED_SIGNATURE` on `/login/step-up`.
- **Recorded evidence ([`evidence/t07_context_passkey.json`](../evidence/t07_context_passkey.json)):**
  - **Naive (`SECURESHOP_NAIVE=context`):** `{"admin_blocked_at_night": false, "location_spoof_bypassed": true, "forged_passkey_accepted": true, ...}`
  - **Secure (default):** `{"admin_blocked_at_night": true, "admin_daytime_far_needs_stepup": true, "admin_daytime_far_passkey_ok": true, "location_spoof_bypassed": false, "forged_passkey_accepted": false, "real_passkey_accepted": true}`

## Topic 8: Password Storage & Brute-Force Protection (`passwords`)
- **Test script:** [`tests/attacks/test_group_b.py`](../tests/attacks/test_group_b.py) (`test_t08_passwords`)
- **Attack request:** Register with breached password `password123`, check login error difference for non-existent vs existing email, and send 6 wrong password attempts.
- **Recorded evidence ([`evidence/t08_passwords.json`](../evidence/t08_passwords.json)):**
  - **Naive (`SECURESHOP_NAIVE=passwords`):** `{"weak_password_accepted": true, "stored_hash_prefix": "482c811da5", "enumerates_users": true, "rate_limited_429": false}` (`482c811da5...` is the unsalted MD5 of `password123`).
  - **Secure (default):** `{"weak_password_accepted": false, "stored_hash_prefix": null, "enumerates_users": false, "rate_limited_429": true}`

## Topic 9: TOTP Replay Protection (`totp`)
- **Test script:** [`tests/attacks/test_group_b.py`](../tests/attacks/test_group_b.py) (`test_t09_totp_replay`)
- **Attack request:** Log in as `admin@secureshop.test` with a valid 6-digit TOTP code, then immediately reuse the exact same code in a second login within the same 30-second window.
- **Recorded evidence ([`evidence/t09_totp.json`](../evidence/t09_totp.json)):**
  - **Naive (`SECURESHOP_NAIVE=totp`):** `{"first_login_ok": true, "replay_login_ok": true}`
  - **Secure (default):** `{"first_login_ok": true, "replay_login_ok": false}`

## Topic 10: Hardened Account Recovery (`recovery`)
- **Test script:** [`tests/attacks/test_group_d.py`](../tests/attacks/test_group_d.py) (`test_t10_recovery`)
- **Attack request:** Check email enumeration on `POST /recover`, request a reset link for `catalog@secureshop.test`, and POST `email=alice@secureshop.test` with wrong full name to hijack Alice's password.
- **Recorded evidence ([`evidence/t10_recovery.json`](../evidence/t10_recovery.json)):**
  - **Naive (`SECURESHOP_NAIVE=recovery`):** `{"enumerates_users": true, "hijacked_other_account_via_form_email": true}`
  - **Secure (default):** `{"enumerates_users": false, "hijacked_other_account_via_form_email": false}`

## Extra X1: CSRF Protection (`csrf`)
- **Test script:** [`tests/attacks/test_group_d.py`](../tests/attacks/test_group_d.py) (`test_x01_csrf`)
- **Attack request:** Forged `POST /account/profile` (`full_name=CSRF Hacked`) without a `csrf_token`.
- **Recorded evidence ([`evidence/x01_csrf.json`](../evidence/x01_csrf.json)):**
  - **Naive (`SECURESHOP_NAIVE=csrf`):** `{"status_code": 200, "profile_modified_without_token": true}`
  - **Secure (default):** `{"status_code": 403, "profile_modified_without_token": false}`

## Extra X2: Output Escaping & CSP Against XSS (`xss`)
- **Test script:** [`tests/attacks/test_group_d.py`](../tests/attacks/test_group_d.py) (`test_x02_xss_output`)
- **Attack request:** `GET /products?q=<script>alert(1)</script>`
- **Recorded evidence ([`evidence/x02_xss_output.json`](../evidence/x02_xss_output.json)):**
  - **Naive (`SECURESHOP_NAIVE=xss`):** `{"raw_script_reflected": true, "escaped_script_present": false, "has_csp_header": false}`
  - **Secure (default):** `{"raw_script_reflected": false, "escaped_script_present": true, "has_csp_header": true}`

## Extra X3: Secure Session Cookie Flags & Headers (`cookies`)
- **Test script:** [`tests/attacks/test_group_d.py`](../tests/attacks/test_group_d.py) (`test_x03_cookies_headers`)
- **Attack request:** Inspect `Set-Cookie` and response headers on `POST /cart/add`.
- **Recorded evidence ([`evidence/x03_cookies_headers.json`](../evidence/x03_cookies_headers.json)):**
  - **Naive (`SECURESHOP_NAIVE=cookies`):** `{"has_httponly": false, "has_samesite_lax": false, "has_x_frame_options": false, "has_nosniff": false}`
  - **Secure (default):** `{"has_httponly": true, "has_samesite_lax": true, "has_x_frame_options": true, "has_nosniff": true}`

