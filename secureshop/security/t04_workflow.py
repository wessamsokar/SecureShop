"""Topic 4: Insufficient workflow validation.

Naive:  Allows /checkout/confirm?order-confirmed=true (or /orders/<id>/confirmation?order-confirmed=true)
        to confirm an unpaid order without paying, and does not enforce the state machine.
Secure: Strict server-side state machine (CREATED -> PAID). Confirmation never mutates
        state, requires status == 'PAID' and ownership by the current user.
"""
from .audit import log_event
from .naive import is_naive


def can_view_confirmation(conn, order, args):
    """Return True if the confirmation page should be shown (and in naive mode, bypass payment)."""
    if is_naive("workflow"):
        # Lab bug: trusting ?order-confirmed=true skips payment and confirms the order!
        if args.get("order-confirmed") == "true":
            if order["status"] != "PAID":
                conn.execute(
                    "UPDATE orders SET status = 'PAID', paid_at = datetime('now') WHERE id = ?",
                    (order["id"],),
                )
            return True
        return order["status"] == "PAID"

    if args.get("order-confirmed"):
        log_event("workflow_bypass_attempt", order_id=order["id"])
    return order["status"] == "PAID"


def can_pay_order(order):
    """Check if an order is in a valid state to be paid."""
    if is_naive("workflow"):
        return order is not None
    return order is not None and order["status"] == "CREATED"
