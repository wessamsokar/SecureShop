"""Orders: create, pay with store credit, read.

States: CREATED -> PAID, or CREATED -> CANCELLED.
Topic 4 (Stage 3) adds the strict workflow checks and the naive version.
"""
import secrets

from .. import db
from ..security import t02_coupons, t04_workflow
from . import coupons


class CheckoutError(Exception):
    """A friendly message for the user; the DB change is rolled back."""


def new_order_id():
    return secrets.token_urlsafe(16)  # 128 random bits, cannot be guessed


def create_order(user_id, priced):
    """Save the priced cart as a CREATED order. Returns the order id."""
    if not priced["lines"]:
        raise CheckoutError("Your cart is empty.")
    order_id = new_order_id()
    with db.transaction() as conn:
        # Only one open order per user: older unpaid ones are cancelled.
        conn.execute(
            "UPDATE orders SET status = 'CANCELLED' WHERE user_id = ? AND status = 'CREATED'",
            (user_id,),
        )
        conn.execute(
            "INSERT INTO orders (id, user_id, status, subtotal_cents, discount_cents, total_cents) "
            "VALUES (?, ?, 'CREATED', ?, ?, ?)",
            (order_id, user_id, priced["subtotal_cents"], priced["discount_cents"], priced["total_cents"]),
        )
        for line in priced["lines"]:
            p = line["product"]
            conn.execute(
                "INSERT INTO order_items (order_id, product_id, name, unit_price_cents, quantity) "
                "VALUES (?, ?, ?, ?, ?)",
                (order_id, p["id"], p["name"], line["unit_cents"], line["quantity"]),
            )
        for d in priced["discounts"]:
            if d["cents"] > 0:
                conn.execute(
                    "INSERT INTO order_coupons (order_id, code, discount_cents) VALUES (?, ?, ?) "
                    "ON CONFLICT(order_id, code) DO UPDATE SET discount_cents = discount_cents + excluded.discount_cents",
                    (order_id, d["code"], d["cents"]),
                )
    return order_id


def get_order(order_id, user_id):
    """The order only if it belongs to this user (others get None -> 404)."""
    if not order_id or len(order_id) > 64:
        return None
    return db.query_one("SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user_id))


def order_items(order_id):
    return db.query_all("SELECT * FROM order_items WHERE order_id = ? ORDER BY name", (order_id,))


def order_coupons(order_id):
    return db.query_all("SELECT * FROM order_coupons WHERE order_id = ? ORDER BY code", (order_id,))


def orders_for_user(user_id):
    return db.query_all(
        "SELECT * FROM orders WHERE user_id = ? AND status != 'CANCELLED' ORDER BY created_at DESC",
        (user_id,),
    )


def pay_with_credit(order_id, user_id):
    """Take the money and the stock in one transaction. Raises CheckoutError."""
    with db.transaction() as conn:
        order = conn.execute(
            "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user_id)
        ).fetchone()
        if order is None:
            raise CheckoutError("Order not found.")
        if not t04_workflow.can_pay_order(order):
            raise CheckoutError("This order cannot be paid (it is already paid or cancelled).")

        coupon_err = t02_coupons.validate_and_redeem_at_payment(
            conn, order_id, user_id, coupons.check_coupon
        )
        if coupon_err:
            raise CheckoutError(coupon_err)

        for item in conn.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)):
            changed = conn.execute(
                "UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ? AND is_active = 1",
                (item["quantity"], item["product_id"], item["quantity"]),
            ).rowcount
            if changed != 1:
                raise CheckoutError(f"Sorry, '{item['name']}' is no longer available in this quantity.")

        # The WHERE makes sure the balance never goes below zero.
        changed = conn.execute(
            "UPDATE users SET store_credit_cents = store_credit_cents - ? "
            "WHERE id = ? AND store_credit_cents >= ?",
            (order["total_cents"], user_id, order["total_cents"]),
        ).rowcount
        if changed != 1:
            balance = conn.execute(
                "SELECT store_credit_cents FROM users WHERE id = ?", (user_id,)
            ).fetchone()[0]
            missing = (order["total_cents"] - balance) / 100
            raise CheckoutError(f"Not enough store credit. You need ${missing:.2f} more.")

        conn.execute(
            "UPDATE orders SET status = 'PAID', paid_at = datetime('now') WHERE id = ?", (order_id,)
        )


def cancel_order(order_id, user_id):
    db.execute(
        "UPDATE orders SET status = 'CANCELLED' WHERE id = ? AND user_id = ? AND status = 'CREATED'",
        (order_id, user_id),
    )
