"""Attack tests for Stage 3 Group D (Topic 10 + Extra rows X1, X2, X3)."""
import requests

from tests.conftest import LiveServer, login_as
from tests.evidence import record


def _recovery_takeover_attack(base_url):
    s = requests.Session()
    # 1. Check user enumeration on /recover
    r_none = s.post(f"{base_url}/recover", data={"email": "nobody@example.com"})
    enumerates = "no account exists" in r_none.text.lower()

    # 2. Request recovery token for catalog@secureshop.test, then POST email=alice@secureshop.test
    s.post(f"{base_url}/recover", data={"email": "catalog@secureshop.test"})
    inbox = s.get(f"{base_url}/dev/inbox.json", params={"to": "catalog@secureshop.test"}).json()
    link = inbox[0]["link"]

    hijack = s.post(
        link,
        data={
            "email": "alice@secureshop.test",
            "full_name": "Wrong Name",
            "password": "Hijacked-Pass-2026!",
            "password_confirm": "Hijacked-Pass-2026!",
        },
    )
    hijacked_alice = "password has been reset" in hijack.text.lower()
    return {
        "enumerates_users": enumerates,
        "hijacked_other_account_via_form_email": hijacked_alice,
    }


def test_t10_recovery(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="recovery").start()
    try:
        naive_res = _recovery_takeover_attack(naive_srv.base_url)
        assert naive_res["enumerates_users"] is True
        assert naive_res["hijacked_other_account_via_form_email"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _recovery_takeover_attack(sec_srv.base_url)
        assert sec_res["enumerates_users"] is False
        assert sec_res["hijacked_other_account_via_form_email"] is False
    finally:
        sec_srv.stop()

    record("t10_recovery", "Topic 10: Hardened account recovery", naive_res, sec_res)


def _csrf_forged_post_attack(base_url):
    s = requests.Session()
    login_as(s, base_url, "alice@secureshop.test", "Alice-Shop-2026!")
    # Turn off automatic CSRF token attachment to simulate a cross-site forged POST
    s.raw_csrf = True
    r = s.post(
        f"{base_url}/account/profile",
        data={"full_name": "CSRF Hacked", "address": "Attacker St", "phone": ""},
    )
    profile_html = s.get(f"{base_url}/account/profile").text
    return {
        "status_code": r.status_code,
        "profile_modified_without_token": "CSRF Hacked" in profile_html,
    }


def test_x01_csrf(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="csrf").start()
    try:
        naive_res = _csrf_forged_post_attack(naive_srv.base_url)
        assert naive_res["status_code"] == 200
        assert naive_res["profile_modified_without_token"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _csrf_forged_post_attack(sec_srv.base_url)
        assert sec_res["status_code"] == 403
        assert sec_res["profile_modified_without_token"] is False
    finally:
        sec_srv.stop()

    record("x01_csrf", "Extra X1: CSRF tokens on all state-changing forms", naive_res, sec_res)


def _xss_reflection_attack(base_url):
    payload = "<script>alert(1)</script>"
    r = requests.get(f"{base_url}/products", params={"q": payload})
    return {
        "raw_script_reflected": payload in r.text,
        "escaped_script_present": "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text,
        "has_csp_header": "Content-Security-Policy" in r.headers,
    }


def test_x02_xss_output(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="xss").start()
    try:
        naive_res = _xss_reflection_attack(naive_srv.base_url)
        assert naive_res["raw_script_reflected"] is True
        assert naive_res["has_csp_header"] is False
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _xss_reflection_attack(sec_srv.base_url)
        assert sec_res["raw_script_reflected"] is False
        assert sec_res["escaped_script_present"] is True
        assert sec_res["has_csp_header"] is True
    finally:
        sec_srv.stop()

    record("x02_xss_output", "Extra X2: Output escaping and CSP against XSS", naive_res, sec_res)


def _cookie_flags_and_headers_check(base_url):
    s = requests.Session()
    r = s.post(f"{base_url}/cart/add", data={"product_id": "2", "quantity": "1"}, allow_redirects=False)
    set_cookie = r.headers.get("Set-Cookie", "")
    return {
        "has_httponly": "httponly" in set_cookie.lower(),
        "has_samesite_lax": "samesite=lax" in set_cookie.lower(),
        "has_x_frame_options": r.headers.get("X-Frame-Options") == "DENY",
        "has_nosniff": r.headers.get("X-Content-Type-Options") == "nosniff",
    }


def test_x03_cookies_headers(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="cookies").start()
    try:
        naive_res = _cookie_flags_and_headers_check(naive_srv.base_url)
        assert naive_res["has_httponly"] is False
        assert naive_res["has_samesite_lax"] is False
        assert naive_res["has_x_frame_options"] is False
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _cookie_flags_and_headers_check(sec_srv.base_url)
        assert sec_res["has_httponly"] is True
        assert sec_res["has_samesite_lax"] is True
        assert sec_res["has_x_frame_options"] is True
        assert sec_res["has_nosniff"] is True
    finally:
        sec_srv.stop()

    record("x03_cookies_headers", "Extra X3: Secure session cookie flags and headers", naive_res, sec_res)
