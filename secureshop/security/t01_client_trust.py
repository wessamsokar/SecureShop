"""Topic 1: Excessive trust in client-side controls.

Naive:  Reads price from the form submitted by the browser and stores it in the cart.
Secure: Ignores any client-sent price; always looks up the price from the database.
"""
from decimal import Decimal, InvalidOperation

from .audit import log_event
from .naive import is_naive


def _parse_client_price_cents(form):
    """Parse a client-sent price (cents or dollars) in naive mode."""
    if "price_cents" in form:
        try:
            return int(form["price_cents"])
        except (TypeError, ValueError):
            return None
    if "price" in form:
        try:
            return int(Decimal(str(form["price"])) * 100)
        except (InvalidOperation, ValueError):
            return None
    return None


def make_cart_entry(product, qty, form):
    """Build the value stored in session['cart'][product_id]."""
    if is_naive("client_trust"):
        client_price = _parse_client_price_cents(form)
        if client_price is not None:
            return {"qty": qty, "price_cents": client_price}
        return {"qty": qty, "price_cents": product["price_cents"]}

    # Secure: warn if someone tried to tamper with price, and store only quantity.
    if "price" in form or "price_cents" in form:
        log_event("client_price_tamper_ignored", product_id=product["id"])
    return qty


def entry_qty(entry):
    if isinstance(entry, dict):
        return int(entry.get("qty", 0))
    return int(entry)


def add_to_entry(existing, product, add_qty, form):
    new_qty = (entry_qty(existing) if existing is not None else 0) + add_qty
    if is_naive("client_trust"):
        client_price = _parse_client_price_cents(form)
        if client_price is not None:
            return {"qty": new_qty, "price_cents": client_price}
        if isinstance(existing, dict) and "price_cents" in existing:
            return {"qty": new_qty, "price_cents": existing["price_cents"]}
        return {"qty": new_qty, "price_cents": product["price_cents"]}
    return new_qty


def update_entry(existing, new_qty):
    if is_naive("client_trust") and isinstance(existing, dict):
        return {"qty": new_qty, "price_cents": existing.get("price_cents")}
    return new_qty


def resolve_unit_price_cents(product, entry):
    """Return the unit price in cents for a cart line."""
    if is_naive("client_trust") and isinstance(entry, dict) and entry.get("price_cents") is not None:
        return int(entry["price_cents"])
    return product["price_cents"]
