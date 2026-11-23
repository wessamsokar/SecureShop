"""Topic 7: Location (Haversine), time window, and passkey challenge-signature.

Home location: (30.0444, 31.2357) Cairo, radius 50 km, allowed hours [8, 22).
Naive:
  - Trusts client form location (client_lat / client_lon) and skips time check.
  - Accepts passkey step-up without verifying the ECDSA signature or consuming the challenge.
Secure:
  - Reads simulated location/time from dev-only test headers (or defaults).
  - Computes Haversine distance <= 50 km and checks hour in [8, 22).
  - Blocks admin login outside [8, 22); requires passkey step-up on any context/typing anomaly.
  - Verifies ECDSA P-256 signature over a single-use random challenge with stored public key.
"""
import base64
import hashlib
import math
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from flask import current_app

from .. import db
from .audit import log_event
from .naive import is_naive

HOME_LAT = 30.0444
HOME_LON = 31.2357
MAX_RADIUS_KM = 50.0
ALLOWED_HOUR_START = 8
ALLOWED_HOUR_END = 22
CHALLENGE_TTL_SECONDS = 5 * 60


def haversine_km(lat1, lon1, lat2, lon2):
    """Great-circle distance between two points on Earth in kilometers."""
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _read_location(req):
    if is_naive("context") and "client_lat" in req.form and "client_lon" in req.form:
        try:
            return float(req.form["client_lat"]), float(req.form["client_lon"])
        except ValueError:
            pass
    if current_app.config.get("DEV_MODE"):
        hdr = req.headers.get("X-Simulated-Location", "").strip()
        if hdr and "," in hdr:
            try:
                lat_s, lon_s = hdr.split(",", 1)
                return float(lat_s), float(lon_s)
            except ValueError:
                return 0.0, 0.0
    return HOME_LAT, HOME_LON


def _read_hour(req):
    if current_app.config.get("DEV_MODE"):
        hdr = req.headers.get("X-Simulated-Hour", "").strip()
        if hdr:
            try:
                return int(hdr)
            except ValueError:
                return -1
    return 14  # default daytime hour inside [8, 22) unless overridden


def evaluate_context(user, req):
    """Return {'blocked': bool, 'step_up': bool, 'reasons': list, 'distance_km': float, 'hour': int}."""
    lat, lon = _read_location(req)
    hour = _read_hour(req)
    distance = round(haversine_km(HOME_LAT, HOME_LON, lat, lon), 2)
    reasons = []
    blocked = False

    if distance > MAX_RADIUS_KM:
        reasons.append(f"location_{distance}km")
        log_event("context_location_anomaly", user_id=user["id"], distance_km=distance)

    if not is_naive("context"):
        if not (ALLOWED_HOUR_START <= hour < ALLOWED_HOUR_END):
            reasons.append(f"hour_{hour}")
            log_event("context_time_anomaly", user_id=user["id"], hour=hour)
            if user["role"] == "admin":
                blocked = True

    return {
        "blocked": blocked,
        "step_up": len(reasons) > 0,
        "reasons": reasons,
        "distance_km": distance,
        "hour": hour,
    }


def generate_passkey_pair():
    """Return (private_pem, public_pem) using ECDSA P-256."""
    priv = ec.generate_private_key(ec.SECP256R1())
    return _pair_to_pem(priv)


def _pair_to_pem(priv):
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def demo_keypair_for(email):
    """Derive a unique ECDSA P-256 (private_pem, public_pem) for each user email."""
    digest = hashlib.sha256(f"secureshop-passkey-v1:{email.strip().lower()}".encode("utf-8")).digest()
    priv_val = (int.from_bytes(digest, "big") % ((1 << 255) - 1)) + 1
    return _pair_to_pem(ec.derive_private_key(priv_val, ec.SECP256R1()))


def demo_private_pem_for(email):
    return demo_keypair_for(email)[0]


def demo_public_pem_for(email):
    return demo_keypair_for(email)[1]


# Alice's unique demo keypair (kept under DEMO_PRIVATE_PEM / DEMO_PUBLIC_PEM for convenience).
DEMO_PRIVATE_PEM, DEMO_PUBLIC_PEM = demo_keypair_for("alice@secureshop.test")


def sign_challenge(private_pem, challenge_str):
    """Sign a challenge string with an ECDSA P-256 private key (for tests & simulated client)."""
    priv = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    sig = priv.sign(challenge_str.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(sig).decode("ascii")


def issue_challenge(user_id):
    """Create and store a one-time random challenge for passkey verification."""
    challenge = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO passkey_challenges (user_id, challenge, expires_ts) VALUES (?, ?, ?)",
        (user_id, challenge, db.now_ts() + CHALLENGE_TTL_SECONDS),
    )
    return challenge


def verify_passkey(user, challenge_str, signature_b64):
    """Verify the signed challenge against the user's stored public key."""
    challenge_str = (challenge_str or "").strip()
    signature_b64 = (signature_b64 or "").strip()
    if not challenge_str or not signature_b64:
        return False, "Challenge and passkey signature are required."

    if is_naive("context"):
        # Vulnerable: does not consume the challenge (reusable) and skips cryptographic verify!
        row = db.query_one(
            "SELECT * FROM passkey_challenges WHERE user_id = ? AND challenge = ?",
            (user["id"], challenge_str),
        )
        if row is not None:
            return True, None
        return False, "Unknown challenge."

    row = db.query_one(
        "SELECT * FROM passkey_challenges WHERE user_id = ? AND challenge = ?",
        (user["id"], challenge_str),
    )
    if row is None or row["used_ts"] is not None or row["expires_ts"] <= db.now_ts():
        log_event("passkey_invalid_or_replayed_challenge", user_id=user["id"])
        return False, "This passkey challenge is invalid, expired, or already used."

    # Single-use: consume the challenge atomically before checking the signature.
    changed = db.execute(
        "UPDATE passkey_challenges SET used_ts = ? WHERE id = ? AND used_ts IS NULL",
        (db.now_ts(), row["id"]),
    ).rowcount
    if changed != 1:
        return False, "This passkey challenge was already used."

    pub_pem = user["passkey_public_pem"]
    if not pub_pem:
        return False, "No passkey is registered for this account."

    try:
        pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        pub.verify(sig_bytes, challenge_str.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        log_event("passkey_bad_signature", user_id=user["id"])
        return False, "Passkey signature verification failed."

    log_event("passkey_verified", user_id=user["id"])
    return True, None
