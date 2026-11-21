"""Attack tests for Stage 3 Group B (Topics 5, 8, 9): naive succeeds, secure fails."""
import re
import sqlite3

import requests

from secureshop.security.t06_keystroke import DEFAULT_SAMPLE_JSON
from secureshop.security.t09_totp import totp_code
from tests.conftest import ADMIN_TOTP_SECRET, LiveServer
from tests.evidence import record


def _twofa_cookie_and_bruteforce_attack(base_url):
    s = requests.Session()
    # Alice logs in with her own password
    r = s.post(f"{base_url}/login", data={"email": "alice@secureshop.test", "password": "Alice-Shop-2026!"})
    assert "/login/2fa" in r.url
    has_verify_cookie = "verify" in s.cookies

    # Attacker swaps the 'verify' cookie to target catalog@secureshop.test
    s.cookies.set("verify", "catalog@secureshop.test", domain="127.0.0.1", path="/")
    s.get(f"{base_url}/login/2fa")
    inbox = s.get(f"{base_url}/dev/inbox.json", params={"to": "catalog@secureshop.test"}).json()
    target_logged_in = False
    if inbox:
        code = re.search(r"(\d{4,6})", inbox[0]["body"]).group(1)
        res = s.post(f"{base_url}/login/2fa", data={"code": code})
        target_logged_in = "Catalog" in res.text or s.get(f"{base_url}/admin/products").status_code == 200

    # Also test rate limit on wrong 2FA codes (6 wrong tries as Alice)
    s2 = requests.Session()
    s2.post(f"{base_url}/login", data={"email": "alice@secureshop.test", "password": "Alice-Shop-2026!"})
    locked = False
    for i in range(6):
        resp = s2.post(f"{base_url}/login/2fa", data={"code": f"000{i}"})
        if "locked" in resp.text.lower() or "wait" in resp.text.lower():
            locked = True
            break

    return {
        "has_verify_cookie": has_verify_cookie,
        "switched_user_via_cookie": target_logged_in,
        "locked_after_wrong_tries": locked,
    }


def test_t05_twofa_logic(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="twofa").start()
    try:
        naive_res = _twofa_cookie_and_bruteforce_attack(naive_srv.base_url)
        assert naive_res["has_verify_cookie"] is True
        assert naive_res["switched_user_via_cookie"] is True
        assert naive_res["locked_after_wrong_tries"] is False
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _twofa_cookie_and_bruteforce_attack(sec_srv.base_url)
        assert sec_res["has_verify_cookie"] is False
        assert sec_res["switched_user_via_cookie"] is False
        assert sec_res["locked_after_wrong_tries"] is True
    finally:
        sec_srv.stop()

    record("t05_twofa_logic", "Topic 5: 2FA broken logic", naive_res, sec_res)


def _password_and_bruteforce_attack(base_url, db_path):
    s = requests.Session()
    # 1. Weak/breached password registration
    reg = s.post(f"{base_url}/register", data={
        "full_name": "Weak User",
        "email": "weak@example.com",
        "password": "password123",
        "password_confirm": "password123",
    })
    weak_accepted = "Check your inbox" in reg.text
    hash_prefix = None
    if weak_accepted:
        conn = sqlite3.connect(db_path)
        row = conn.execute("SELECT password_hash FROM users WHERE email = 'weak@example.com'").fetchone()
        conn.close()
        hash_prefix = row[0][:10] if row else None

    # 2. User enumeration + brute force (6 wrong attempts)
    no_user = s.post(f"{base_url}/login", data={"email": "nobody@example.com", "password": "wrong"}).text
    wrong_pw = s.post(f"{base_url}/login", data={"email": "alice@secureshop.test", "password": "wrong"}).text
    enumerates_users = ("no account" in no_user.lower()) and ("incorrect password" in wrong_pw.lower())

    got_429 = False
    for _ in range(6):
        r = s.post(f"{base_url}/login", data={"email": "alice@secureshop.test", "password": "wrong"})
        if r.status_code == 429:
            got_429 = True
            break

    return {
        "weak_password_accepted": weak_accepted,
        "stored_hash_prefix": hash_prefix,
        "enumerates_users": enumerates_users,
        "rate_limited_429": got_429,
    }


def test_t08_passwords(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="passwords").start()
    try:
        naive_res = _password_and_bruteforce_attack(naive_srv.base_url, naive_srv.db_path)
        assert naive_res["weak_password_accepted"] is True
        assert naive_res["enumerates_users"] is True
        assert naive_res["rate_limited_429"] is False
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _password_and_bruteforce_attack(sec_srv.base_url, sec_srv.db_path)
        assert sec_res["weak_password_accepted"] is False
        assert sec_res["enumerates_users"] is False
        assert sec_res["rate_limited_429"] is True
    finally:
        sec_srv.stop()

    record("t08_passwords", "Topic 8: Password storage & brute-force protection", naive_res, sec_res)


def _totp_replay_attack(base_url):
    code = totp_code(ADMIN_TOTP_SECRET)

    # First login with current TOTP code
    s1 = requests.Session()
    s1.post(f"{base_url}/login", data={
        "email": "admin@secureshop.test",
        "password": "Admin-Shop-2026!",
        "keystroke_json": DEFAULT_SAMPLE_JSON,
    })
    r1 = s1.post(f"{base_url}/login/2fa", data={"code": code})
    first_ok = "Log out" in r1.text

    # Immediately replay the exact same TOTP code in a second login
    s2 = requests.Session()
    s2.post(f"{base_url}/login", data={
        "email": "admin@secureshop.test",
        "password": "Admin-Shop-2026!",
        "keystroke_json": DEFAULT_SAMPLE_JSON,
    })
    r2 = s2.post(f"{base_url}/login/2fa", data={"code": code})
    replay_ok = "Log out" in r2.text

    return {"first_login_ok": first_ok, "replay_login_ok": replay_ok}


def test_t09_totp_replay(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="totp").start()
    try:
        naive_res = _totp_replay_attack(naive_srv.base_url)
        assert naive_res["first_login_ok"] is True
        assert naive_res["replay_login_ok"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _totp_replay_attack(sec_srv.base_url)
        assert sec_res["first_login_ok"] is True
        assert sec_res["replay_login_ok"] is False
    finally:
        sec_srv.stop()

    record("t09_totp", "Topic 9: TOTP replay protection", naive_res, sec_res)
