"""Topic 6: Typing / keystroke dynamics anomaly detection.

Naive:  Trusts a browser-supplied score or flag (client_z_score / keystroke_anomaly=false).
Secure: Server computes the z-score from raw dwell and flight millisecond arrays
        against the user's enrolled profile. If z > 2.5 (or data is missing/too short),
        step-up MFA (passkey) is required.
"""
import json

from .audit import log_event
from .naive import is_naive

DEFAULT_PROFILE = {
    "dwell_mean": 100.0,
    "dwell_std": 15.0,
    "flight_mean": 120.0,
    "flight_std": 20.0,
}
DEFAULT_SAMPLE_JSON = json.dumps({
    "dwell_ms": [98, 102, 96, 101, 99, 103, 97, 100],
    "flight_ms": [118, 122, 116, 121, 119, 124, 117],
})
Z_THRESHOLD = 2.5
MIN_KEYS = 4


def evaluate_keystrokes(user, form):
    """Return {'anomaly': bool, 'z_score': float|None, 'reason': str|None}."""
    if is_naive("keystroke"):
        # Vulnerable: trusts the browser's self-reported anomaly flag or z-score!
        if form.get("keystroke_anomaly") == "false":
            return {"anomaly": False, "z_score": 0.0, "reason": None}
        if "client_z_score" in form:
            try:
                cz = float(form["client_z_score"])
                return {"anomaly": cz > Z_THRESHOLD, "z_score": cz, "reason": "client_z" if cz > Z_THRESHOLD else None}
            except ValueError:
                pass

    profile_raw = user["keystroke_profile"] if user and "keystroke_profile" in user.keys() else None
    if not profile_raw:
        return {"anomaly": False, "z_score": 0.0, "reason": None}
    profile = json.loads(profile_raw)

    raw_json = form.get("keystroke_json", "")
    if not raw_json:
        log_event("keystroke_missing", user_id=user["id"])
        return {"anomaly": True, "z_score": None, "reason": "missing_keystroke_data"}

    try:
        data = json.loads(raw_json)
        dwell = [float(x) for x in data.get("dwell_ms", [])]
        flight = [float(x) for x in data.get("flight_ms", [])]
    except (ValueError, TypeError, AttributeError):
        log_event("keystroke_malformed", user_id=user["id"])
        return {"anomaly": True, "z_score": None, "reason": "malformed_keystroke_data"}

    if len(dwell) < MIN_KEYS or len(flight) < MIN_KEYS - 1:
        log_event("keystroke_too_short", user_id=user["id"], count=len(dwell))
        return {"anomaly": True, "z_score": None, "reason": "pasted_or_too_few_keys"}

    if any(x < 0 or x > 5000 for x in dwell + flight):
        log_event("keystroke_out_of_bounds", user_id=user["id"])
        return {"anomaly": True, "z_score": None, "reason": "invalid_timing_values"}

    dwell_mean = sum(dwell) / len(dwell)
    flight_mean = sum(flight) / len(flight)
    z_dwell = abs(dwell_mean - profile["dwell_mean"]) / max(profile["dwell_std"], 1.0)
    z_flight = abs(flight_mean - profile["flight_mean"]) / max(profile["flight_std"], 1.0)
    z_score = round(max(z_dwell, z_flight), 2)

    if z_score > Z_THRESHOLD:
        log_event("keystroke_anomaly", user_id=user["id"], z_score=z_score)
        return {"anomaly": True, "z_score": z_score, "reason": f"z_score_{z_score}"}
    return {"anomaly": False, "z_score": z_score, "reason": None}
