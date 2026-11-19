"""Topic 2: Flawed enforcement of business rules (coupons).

Naive:  Only checks whether the new code equals the last applied code, so an
        attacker can alternate two codes (NEWCUST5 / SIGNUP30) to stack
        unlimited discounts. No per-user redemption tracking, no total cap.
Secure: Unique set of applied codes, max 40% total order discount cap, one use
        per code per user (enforced in DB), and full re-validation at checkout.
"""
from .. import db
from .audit import log_event
from .naive import is_naive

MAX_ORDER_DISCOUNT_PERCENT = 40
MAX_COUPONS_PER_ORDER = 2


def can_apply_coupon(code, existing_codes, user_id, coupon, subtotal_cents, check_basic_fn):
    """Return an error string, or None if the coupon may be added to the cart."""
    if is_naive("coupons"):
        # Lab bug: only checks the last code, allowing alternating codes!
        if existing_codes and existing_codes[-1] == code:
            return "You just applied this coupon."
        return check_basic_fn(coupon, subtotal_cents)

    if code in existing_codes:
        return "This code is already in your cart."
    if len(existing_codes) >= MAX_COUPONS_PER_ORDER:
        return f"You can use at most {MAX_COUPONS_PER_ORDER} coupons per order."
    problem = check_basic_fn(coupon, subtotal_cents)
    if problem:
        return problem
    if user_id is not None and has_redeemed(user_id, code):
        return "You have already used this coupon on a previous order."
    return None


def has_redeemed(user_id, code):
    row = db.query_one(
        "SELECT 1 FROM coupon_redemptions WHERE user_id = ? AND code = ?",
        (user_id, code),
    )
    return row is not None


def cap_total_discount(total_discount_cents, subtotal_cents):
    """Apply the order-wide maximum discount cap in secure mode."""
    if is_naive("coupons"):
        return min(total_discount_cents, subtotal_cents)
    max_allowed = subtotal_cents * MAX_ORDER_DISCOUNT_PERCENT // 100
    return min(total_discount_cents, max_allowed, subtotal_cents)


def validate_and_redeem_at_payment(conn, order_id, user_id, check_basic_fn):
    """Re-validate every coupon on the order and record single-use redemptions."""
    if is_naive("coupons"):
        return None
    applied = conn.execute(
        "SELECT code FROM order_coupons WHERE order_id = ?", (order_id,)
    ).fetchall()
    order = conn.execute(
        "SELECT subtotal_cents FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
    for row in applied:
        code = row["code"]
        coupon = conn.execute("SELECT * FROM coupons WHERE code = ?", (code,)).fetchone()
        problem = check_basic_fn(coupon, order["subtotal_cents"])
        if problem:
            return f"Coupon {code} is no longer valid: {problem}"
        already = conn.execute(
            "SELECT 1 FROM coupon_redemptions WHERE user_id = ? AND code = ?",
            (user_id, code),
        ).fetchone()
        if already:
            log_event("coupon_reuse_blocked", user_id=user_id, code=code, order_id=order_id)
            return f"Coupon {code} has already been used by your account."
        conn.execute(
            "INSERT INTO coupon_redemptions (user_id, code, order_id) VALUES (?, ?, ?)",
            (user_id, code, order_id),
        )
    return None
