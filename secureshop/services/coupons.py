"""Coupon rules (basic version).

Topic 2 (Stage 3) adds: one use per code per user, a maximum total
discount, and full re-validation at payment, plus the naive version.
"""
from .. import db


def find_coupon(code):
    return db.query_one("SELECT * FROM coupons WHERE code = ?", (code,))


def check_coupon(coupon, subtotal_cents):
    """Return an error message, or None if the coupon can be used now."""
    if coupon is None or not coupon["is_active"]:
        return "This coupon code does not exist or is no longer active."
    if coupon["expires_ts"] is not None and coupon["expires_ts"] <= db.now_ts():
        return "This coupon has expired."
    if subtotal_cents < coupon["min_subtotal_cents"]:
        need = coupon["min_subtotal_cents"] / 100
        return f"This coupon needs a cart total of at least ${need:.2f}."
    return None


def discount_for(coupon, subtotal_cents):
    if coupon["kind"] == "percent":
        cents = subtotal_cents * coupon["value"] // 100
    else:
        cents = coupon["value"]
    if coupon["max_discount_cents"] is not None:
        cents = min(cents, coupon["max_discount_cents"])
    return min(cents, subtotal_cents)


def compute_discounts(codes, subtotal_cents):
    """Discount lines for the codes in the cart. Invalid codes give 0 and a note."""
    result = []
    for code in codes:
        coupon = find_coupon(code)
        error = check_coupon(coupon, subtotal_cents)
        cents = 0 if error else discount_for(coupon, subtotal_cents)
        result.append({"code": code, "cents": cents, "error": error})
    return result
