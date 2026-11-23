"""Attack tests for Stage 3 Group C (Topics 6 & 7): naive succeeds, secure fails."""
import json
import re

import requests

from secureshop.security.t06_keystroke import DEFAULT_SAMPLE_JSON
from secureshop.security.t07_context_passkey import DEMO_PRIVATE_PEM, demo_private_pem_for, sign_challenge
from secureshop.security.t09_totp import totp_code
from tests.conftest import ADMIN_TOTP_SECRET, LiveServer
from tests.evidence import record


def _complete_email_2fa(session, base_url, email):
    inbox = session.get(f"{base_url}/dev/inbox.json", params={"to": email}).json()
    code = re.search(r"(\d{4,6})", inbox[0]["body"]).group(1)
    return session.post(f"{base_url}/login/2fa", data={"code": code})


def _keystroke_spoof_attack(base_url):
    s = requests.Session()
    bot_timings = json.dumps({"dwell_ms": [5, 5, 5, 5, 5], "flight_ms": [5, 5, 5, 5]})
    r = s.post(
        f"{base_url}/login",
        data={
            "email": "alice@secureshop.test",
            "password": "Alice-Shop-2026!",
            "keystroke_json": bot_timings,
            "client_z_score": "0.1",
            "keystroke_anomaly": "false",
        },
    )
    assert "/login/2fa" in r.url
    after_2fa = _complete_email_2fa(s, base_url, "alice@secureshop.test")
    redirected_to_step_up = "/login/step-up" in after_2fa.url
    bypassed_step_up = "Log out" in after_2fa.text and not redirected_to_step_up
    return {
        "bypassed_step_up": bypassed_step_up,
        "redirected_to_step_up": redirected_to_step_up,
    }


def test_t06_keystroke(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="keystroke").start()
    try:
        naive_res = _keystroke_spoof_attack(naive_srv.base_url)
        assert naive_res["bypassed_step_up"] is True
        assert naive_res["redirected_to_step_up"] is False
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _keystroke_spoof_attack(sec_srv.base_url)
        assert sec_res["bypassed_step_up"] is False
        assert sec_res["redirected_to_step_up"] is True
    finally:
        sec_srv.stop()

    record("t06_keystroke", "Topic 6: Typing/keystroke anomaly detection", naive_res, sec_res)


def _context_and_passkey_attack(base_url):
    # 1. Admin login at 03:00 AM (outside [8, 22))
    adm = requests.Session()
    adm_r = adm.post(
        f"{base_url}/login",
        headers={"X-Simulated-Hour": "3"},
        data={
            "email": "admin@secureshop.test",
            "password": "Admin-Shop-2026!",
            "keystroke_json": DEFAULT_SAMPLE_JSON,
        },
    )
    admin_blocked_at_night = adm_r.status_code == 403

    # 2. Location spoofing: server header is London (51.5074,-0.1278), client form claims Cairo
    s = requests.Session()
    s.post(
        f"{base_url}/login",
        headers={"X-Simulated-Location": "51.5074,-0.1278"},
        data={
            "email": "alice@secureshop.test",
            "password": "Alice-Shop-2026!",
            "keystroke_json": DEFAULT_SAMPLE_JSON,
            "client_lat": "30.0444",
            "client_lon": "31.2357",
        },
    )
    after_2fa = _complete_email_2fa(s, base_url, "alice@secureshop.test")
    location_spoof_bypassed = "Log out" in after_2fa.text and "/login/step-up" not in after_2fa.url

    # 3. Passkey signature forgery on /login/step-up
    s2 = requests.Session()
    s2.post(
        f"{base_url}/login",
        headers={"X-Simulated-Location": "51.5074,-0.1278"},
        data={
            "email": "alice@secureshop.test",
            "password": "Alice-Shop-2026!",
            "keystroke_json": DEFAULT_SAMPLE_JSON,
        },
    )
    step_page = _complete_email_2fa(s2, base_url, "alice@secureshop.test")
    assert "/login/step-up" in step_page.url
    challenge = re.search(r'name="challenge"[^>]*value="([^"]+)"', step_page.text).group(1)

    forged_res = s2.post(
        f"{base_url}/login/step-up",
        data={"challenge": challenge, "signature": "FORGED_SIGNATURE"},
    )
    forged_passkey_accepted = "Log out" in forged_res.text

    # In secure mode, verify that a real ECDSA P-256 signature on the fresh challenge succeeds
    real_passkey_accepted = None
    if not forged_passkey_accepted:
        fresh_challenge = re.search(r'name="challenge"[^>]*value="([^"]+)"', forged_res.text).group(1)
        # Replaying the consumed challenge with a real signature must fail
        replay_res = s2.post(
            f"{base_url}/login/step-up",
            data={"challenge": challenge, "signature": sign_challenge(DEMO_PRIVATE_PEM, challenge)},
        )
        assert "Log out" not in replay_res.text
        newest_challenge = re.search(r'name="challenge"[^>]*value="([^"]+)"', replay_res.text).group(1)
        valid_res = s2.post(
            f"{base_url}/login/step-up",
            data={"challenge": newest_challenge, "signature": sign_challenge(DEMO_PRIVATE_PEM, newest_challenge)},
        )
        real_passkey_accepted = "Log out" in valid_res.text

    # 4. Admin login from > 50 km during allowed daytime hours (hour=14) -> step-up required & succeeds with valid passkey
    adm_day = requests.Session()
    adm_day.post(
        f"{base_url}/login",
        headers={"X-Simulated-Location": "51.5074,-0.1278", "X-Simulated-Hour": "14"},
        data={
            "email": "admin@secureshop.test",
            "password": "Admin-Shop-2026!",
            "keystroke_json": DEFAULT_SAMPLE_JSON,
        },
    )
    adm_2fa = adm_day.post(f"{base_url}/login/2fa", data={"code": totp_code(ADMIN_TOTP_SECRET)})
    admin_daytime_far_needs_stepup = "/login/step-up" in adm_2fa.url
    admin_daytime_far_passkey_ok = False
    if admin_daytime_far_needs_stepup:
        adm_chal = re.search(r'name="challenge"[^>]*value="([^"]+)"', adm_2fa.text).group(1)
        admin_priv = demo_private_pem_for("admin@secureshop.test")
        adm_step = adm_day.post(
            f"{base_url}/login/step-up",
            data={"challenge": adm_chal, "signature": sign_challenge(admin_priv, adm_chal)},
        )
        admin_daytime_far_passkey_ok = "Log out" in adm_step.text

    return {
        "admin_blocked_at_night": admin_blocked_at_night,
        "admin_daytime_far_needs_stepup": admin_daytime_far_needs_stepup,
        "admin_daytime_far_passkey_ok": admin_daytime_far_passkey_ok,
        "location_spoof_bypassed": location_spoof_bypassed,
        "forged_passkey_accepted": forged_passkey_accepted,
        "real_passkey_accepted": real_passkey_accepted,
    }


def test_t07_context_passkey(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="context").start()
    try:
        naive_res = _context_and_passkey_attack(naive_srv.base_url)
        assert naive_res["admin_blocked_at_night"] is False
        assert naive_res["location_spoof_bypassed"] is True
        assert naive_res["forged_passkey_accepted"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _context_and_passkey_attack(sec_srv.base_url)
        assert sec_res["admin_blocked_at_night"] is True
        assert sec_res["admin_daytime_far_needs_stepup"] is True
        assert sec_res["admin_daytime_far_passkey_ok"] is True
        assert sec_res["location_spoof_bypassed"] is False
        assert sec_res["forged_passkey_accepted"] is False
        assert sec_res["real_passkey_accepted"] is True
    finally:
        sec_srv.stop()

    record("t07_context_passkey", "Topic 7: Location, time window and passkey verification", naive_res, sec_res)
