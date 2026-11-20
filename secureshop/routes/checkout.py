"""Checkout: review -> create order -> pay with store credit -> confirmation."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import db
from ..security import t04_workflow
from ..security.audit import log_event
from ..security.authz import login_required
from ..services import cart as cart_service
from ..services import orders

bp = Blueprint("checkout", __name__)


def _own_order_or_404(order_id):
    order = orders.get_order(order_id, g.user["id"])
    if order is None:
        abort(404)
    return order


@bp.route("/checkout", methods=["GET", "POST"])
@login_required
def review():
    priced = cart_service.priced_cart()
    if not priced["lines"]:
        flash({"title": "Your cart is empty", "text": "Add some products before checking out."}, "info")
        return redirect(url_for("cart.view"))
    bad = [d for d in priced["discounts"] if d["error"]]
    if request.method == "POST":
        if bad:
            flash({"title": "Please remove the coupons that no longer work",
                   "text": "Then try again."}, "error")
            return redirect(url_for("cart.view"))
        try:
            order_id = orders.create_order(g.user["id"], priced)
        except orders.CheckoutError as exc:
            flash({"title": "We couldn't create your order", "text": str(exc)}, "error")
            return redirect(url_for("cart.view"))
        log_event("order_created", order_id=order_id, total_cents=priced["total_cents"])
        return redirect(url_for("checkout.pay", order_id=order_id))
    return render_template("checkout/review.html", cart=priced, bad=bad)


@bp.route("/orders/<order_id>/pay", methods=["GET", "POST"])
@login_required
def pay(order_id):
    order = _own_order_or_404(order_id)
    if order["status"] == "PAID":
        return redirect(url_for("checkout.confirmation", order_id=order_id))
    if order["status"] != "CREATED":
        flash({"title": "This order was cancelled", "text": "Please check out again."}, "error")
        return redirect(url_for("cart.view"))

    if request.method == "POST":
        try:
            orders.pay_with_credit(order_id, g.user["id"])
        except orders.CheckoutError as exc:
            log_event("payment_failed", order_id=order_id, reason=str(exc))
            flash({"title": "Payment did not go through", "text": str(exc)}, "error")
            return redirect(url_for("checkout.pay", order_id=order_id))
        cart_service.clear_cart()
        log_event("order_paid", order_id=order_id, total_cents=order["total_cents"])
        return redirect(url_for("checkout.confirmation", order_id=order_id))

    return render_template("checkout/pay.html", order=order,
                           items=orders.order_items(order_id), coupons=orders.order_coupons(order_id))


@bp.get("/orders/<order_id>/confirmation")
@login_required
def confirmation(order_id):
    order = _own_order_or_404(order_id)
    if not t04_workflow.can_view_confirmation(db.get_db(), order, request.args):
        flash({"title": "This order is not paid yet"}, "error")
        return redirect(url_for("checkout.pay", order_id=order_id))
    order = _own_order_or_404(order_id)
    return render_template("checkout/confirmation.html", order=order,
                           items=orders.order_items(order_id), coupons=orders.order_coupons(order_id))


@bp.post("/orders/<order_id>/cancel")
@login_required
def cancel(order_id):
    _own_order_or_404(order_id)
    orders.cancel_order(order_id, g.user["id"])
    log_event("order_cancelled", order_id=order_id)
    flash({"title": "Your order was cancelled", "text": "Your cart is still saved."}, "info")
    return redirect(url_for("cart.view"))
