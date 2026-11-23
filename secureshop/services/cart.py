"""Session cart and price calculation.

The cart in the session stores only {product_id: quantity}.
Prices always come from the database when the cart is shown or paid.
"""
import json

from flask import current_app, session

from .. import db
from ..security import t01_client_trust, t02_coupons
from . import coupons


def _sync_user_cart():
    """Persist the current session cart and coupons for the logged-in user."""
    user_id = session.get("user_id")
    if not user_id:
        return
    db.execute(
        "INSERT INTO user_carts (user_id, cart_json, coupons_json) VALUES (?, ?, ?) "
        "ON CONFLICT(user_id) DO UPDATE SET cart_json = excluded.cart_json, "
        "coupons_json = excluded.coupons_json",
        (user_id, json.dumps(session.get("cart", {})), json.dumps(session.get("coupons", []))),
    )


def restore_user_cart(user_id):
    """Load the user's saved cart from SQLite into the session on login."""
    row = db.query_one("SELECT cart_json, coupons_json FROM user_carts WHERE user_id = ?", (user_id,))
    saved_cart = json.loads(row["cart_json"]) if row else {}
    saved_coupons = json.loads(row["coupons_json"]) if row else []
    guest_cart = session.get("cart", {})
    merged_cart = {**saved_cart, **guest_cart}
    guest_coupons = session.get("coupons", [])
    merged_coupons = list(dict.fromkeys(saved_coupons + guest_coupons))
    if merged_cart:
        session["cart"] = merged_cart
    else:
        session.pop("cart", None)
    if merged_coupons:
        session["coupons"] = merged_coupons
    else:
        session.pop("coupons", None)
    _sync_user_cart()


def get_cart():
    return dict(session.get("cart", {}))


def save_cart(cart):
    session["cart"] = cart
    _sync_user_cart()


def cart_count():
    return sum(t01_client_trust.entry_qty(v) for v in session.get("cart", {}).values())


def get_coupon_codes():
    return list(session.get("coupons", []))


def save_coupon_codes(codes):
    session["coupons"] = codes
    _sync_user_cart()


def clear_cart():
    session.pop("cart", None)
    session.pop("coupons", None)
    _sync_user_cart()


def priced_cart(cart=None, codes=None):
    """Build lines, subtotal, discounts and total from DB prices."""
    cart = get_cart() if cart is None else cart
    codes = get_coupon_codes() if codes is None else codes
    lines = []
    if cart:
        ids = [int(pid) for pid in cart]
        marks = ",".join("?" * len(ids))
        rows = db.query_all(
            f"SELECT * FROM products WHERE is_active = 1 AND id IN ({marks})", ids
        )
        for product in rows:
            entry = cart[str(product["id"])]
            qty = t01_client_trust.entry_qty(entry)
            unit_cents = t01_client_trust.resolve_unit_price_cents(product, entry)
            lines.append({
                "product": product,
                "quantity": qty,
                "unit_cents": unit_cents,
                "line_cents": unit_cents * qty,
                "max_qty": min(current_app.config["MAX_QTY_PER_LINE"], product["stock"]),
            })
    lines.sort(key=lambda line: line["product"]["name"])
    subtotal = sum(line["line_cents"] for line in lines)
    discounts = coupons.compute_discounts(codes, subtotal)
    discount_total = t02_coupons.cap_total_discount(sum(d["cents"] for d in discounts), subtotal)
    return {
        "lines": lines,
        "subtotal_cents": subtotal,
        "discounts": discounts,
        "discount_cents": discount_total,
        "total_cents": subtotal - discount_total,
    }
