"""Session cart: add, change quantity, remove, coupons."""
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from .. import db, validation
from ..security import t01_client_trust, t02_coupons
from ..security.authz import safe_next
from ..services import cart as cart_service
from ..services import coupons as coupon_service

bp = Blueprint("cart", __name__, url_prefix="/cart")


def _error(title, text=""):
    flash({"title": title, "text": text}, "error")


def _back(default="cart.view"):
    return redirect(safe_next(request.form.get("next")) or url_for(default))


def _read_product_id():
    pid, err = validation.int_in_range(request.form.get("product_id"), 1, 10**9, "Product")
    if err:
        return None
    return db.query_one("SELECT * FROM products WHERE id = ? AND is_active = 1", (pid,))


@bp.get("")
def view():
    priced = cart_service.priced_cart()
    return render_template("shop/cart.html", cart=priced)


@bp.post("/add")
def add():
    product = _read_product_id()
    if product is None:
        _error("We could not find this product", "It may have been removed from the shop.")
        return _back()
    limit = min(current_app.config["MAX_QTY_PER_LINE"], product["stock"])
    qty, err = validation.int_in_range(request.form.get("quantity", "1"), 1, max(limit, 1), "Quantity")
    if product["stock"] < 1:
        _error("Sorry, this product is sold out.")
        return _back()
    if err:
        _error("Please choose a valid quantity", err)
        return _back()

    cart = cart_service.get_cart()
    key = str(product["id"])
    if key not in cart and len(cart) >= current_app.config["MAX_CART_LINES"]:
        _error("Your cart is full", "Please check out or remove some items first.")
        return _back()
    new_qty = t01_client_trust.entry_qty(cart[key]) + qty if key in cart else qty
    if new_qty > limit:
        _error("That is more than we can sell", f"You can have at most {limit} of this item in your cart.")
        return _back()
    cart[key] = t01_client_trust.add_to_entry(cart.get(key), product, qty, request.form)
    cart_service.save_cart(cart)
    flash({"title": f"Added {qty} × {product['name']} to your cart."}, "success")
    return _back()


@bp.post("/update")
def update():
    product = _read_product_id()
    cart = cart_service.get_cart()
    if product is None or str(product["id"]) not in cart:
        _error("This item is not in your cart.")
        return _back()
    limit = min(current_app.config["MAX_QTY_PER_LINE"], product["stock"])
    qty, err = validation.int_in_range(request.form.get("quantity"), 0, max(limit, 0), "Quantity")
    if err:
        _error("Please choose a valid quantity", err)
        return _back()
    if qty == 0:
        del cart[str(product["id"])]
    else:
        key = str(product["id"])
        cart[key] = t01_client_trust.update_entry(cart[key], qty)
    cart_service.save_cart(cart)
    flash({"title": "Your cart was updated."}, "success")
    return _back()


@bp.post("/remove")
def remove():
    pid = request.form.get("product_id", "")
    cart = cart_service.get_cart()
    if cart.pop(pid, None) is None:
        _error("This item is not in your cart.")
    else:
        cart_service.save_cart(cart)
        flash({"title": "The item was removed from your cart."}, "success")
    return _back()


@bp.post("/coupon")
def apply_coupon():
    code, err = validation.coupon_code(request.form.get("code"))
    if err:
        _error("We couldn't apply this coupon", err)
        return _back()
    codes = cart_service.get_coupon_codes()
    subtotal = cart_service.priced_cart(codes=[])["subtotal_cents"]
    coupon = coupon_service.find_coupon(code)
    user_id = g.user["id"] if g.get("user") else None
    problem = t02_coupons.can_apply_coupon(code, codes, user_id, coupon, subtotal, coupon_service.check_coupon)
    if problem:
        _error("We couldn't apply this coupon", problem)
        return _back()
    codes.append(code)
    cart_service.save_coupon_codes(codes)
    flash({"title": f"Coupon {code} applied."}, "success")
    return _back()


@bp.post("/coupon/remove")
def remove_coupon():
    code = request.form.get("code", "")
    codes = [c for c in cart_service.get_coupon_codes() if c != code]
    cart_service.save_coupon_codes(codes)
    flash({"title": "Coupon removed."}, "info")
    return _back()
