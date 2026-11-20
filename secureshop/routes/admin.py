"""Admin panel. Each page allows only the roles that need it (least privilege).

Separation of duties: an admin cannot change their own role, status or
store credit; every change is written to the audit log.
"""
import datetime as dt
from pathlib import Path

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import db, validation
from ..security.audit import log_event
from ..security.authz import ROLES, STAFF_ROLES, role_required

bp = Blueprint("admin", __name__, url_prefix="/admin")

PRODUCT_ROLES = ("catalog_manager", "admin")
COUPON_ROLES = ("marketing", "admin")
IMAGE_DIR = Path(__file__).resolve().parent.parent / "static" / "img" / "products"


def product_images():
    return sorted(p.name for p in IMAGE_DIR.glob("*.svg"))


def _checkbox(name):
    return 1 if request.form.get(name) == "1" else 0


def _cents_text(cents):
    """1250 -> '12.50' for form fields."""
    return "" if cents is None else f"{cents // 100}.{cents % 100:02d}"


def _product_display(p):
    """Values for the product form fields (strings, as the user types them)."""
    if p is None:
        return {"is_active": 1, "image": "default.svg", "stock": "10"}
    return {"name": p["name"], "description": p["description"], "category": p["category"],
            "price": _cents_text(p["price_cents"]), "stock": str(p["stock"]), "image": p["image"],
            "is_active": p["is_active"], "is_featured": p["is_featured"]}


def _coupon_display(c):
    if c is None:
        return {"is_active": 1, "kind": "percent", "min_subtotal": "0.00"}
    expires = ""
    if c["expires_ts"]:
        expires = dt.datetime.fromtimestamp(c["expires_ts"]).date().isoformat()
    return {"code": c["code"], "description": c["description"], "kind": c["kind"],
            "value": str(c["value"]) if c["kind"] == "percent" else _cents_text(c["value"]),
            "min_subtotal": _cents_text(c["min_subtotal_cents"]),
            "max_discount": _cents_text(c["max_discount_cents"]),
            "expires": expires, "is_active": c["is_active"]}


@bp.get("")
@role_required(*STAFF_ROLES)
def dashboard():
    stats = {
        "users": db.query_one("SELECT COUNT(*) FROM users")[0],
        "products": db.query_one("SELECT COUNT(*) FROM products WHERE is_active = 1")[0],
        "coupons": db.query_one("SELECT COUNT(*) FROM coupons WHERE is_active = 1")[0],
        "paid_orders": db.query_one("SELECT COUNT(*) FROM orders WHERE status = 'PAID'")[0],
    }
    return render_template("admin/dashboard.html", stats=stats)


# ---------- Users (admin only) ----------

@bp.get("/users")
@role_required("admin")
def users():
    q, _err = validation.text(request.args.get("q", ""), "search", required=False)
    q = q or ""
    rows = db.query_all(
        "SELECT * FROM users WHERE email LIKE ? OR full_name LIKE ? ORDER BY id",
        (f"%{q}%", f"%{q}%"))
    return render_template("admin/users.html", users=rows, q=q)


@bp.route("/users/<int:user_id>", methods=["GET", "POST"])
@role_required("admin")
def user_edit(user_id):
    user = db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if user is None:
        abort(404)
    errors = {}
    is_self = user_id == g.user["id"]
    if request.method == "POST":
        role = request.form.get("role", "")
        if role not in ROLES:
            errors["role"] = "Please choose a role from the list."
        credit, err = validation.money_to_cents(request.form.get("credit", ""), "Store credit",
                                                low=0, high=100_000_00)
        if err:
            errors["credit"] = err
        is_active, is_confirmed = _checkbox("is_active"), _checkbox("is_confirmed")
        if is_self and (role != user["role"] or credit != user["store_credit_cents"] or not is_active):
            errors["form"] = ("You cannot change your own role, status or store credit. "
                              "Ask another admin to do it.")
        if not errors:
            db.execute("UPDATE users SET role = ?, store_credit_cents = ?, is_active = ?, is_confirmed = ? "
                       "WHERE id = ?", (role, credit, is_active, is_confirmed, user_id))
            log_event("admin_user_updated", target_user=user_id,
                      before={"role": user["role"], "credit": user["store_credit_cents"],
                              "active": user["is_active"], "confirmed": user["is_confirmed"]},
                      after={"role": role, "credit": credit, "active": is_active, "confirmed": is_confirmed})
            flash({"title": f"User {user['email']} was updated."}, "success")
            return redirect(url_for("admin.users"))
    return render_template("admin/user_edit.html", user=user, roles=ROLES, errors=errors, is_self=is_self)


# ---------- Products (catalog manager, admin) ----------

@bp.get("/products")
@role_required(*PRODUCT_ROLES)
def products():
    rows = db.query_all("SELECT * FROM products ORDER BY is_active DESC, name")
    return render_template("admin/products.html", products=rows)


def _read_product_form():
    errors, data = {}, {}
    data["name"], errors["name"] = validation.text(request.form.get("name"), "product_name", label="Name")
    data["description"], errors["description"] = validation.text(
        request.form.get("description"), "description", required=False)
    data["category"], errors["category"] = validation.text(request.form.get("category"), "category")
    data["price_cents"], errors["price"] = validation.money_to_cents(request.form.get("price"), "Price")
    data["stock"], errors["stock"] = validation.int_in_range(request.form.get("stock"), 0, 100000, "Stock")
    data["image"] = request.form.get("image", "")
    if data["image"] not in product_images():
        errors["image"] = "Please choose an image from the list."
    data["is_active"], data["is_featured"] = _checkbox("is_active"), _checkbox("is_featured")
    return data, {k: v for k, v in errors.items() if v}


@bp.route("/products/new", methods=["GET", "POST"])
@bp.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
@role_required(*PRODUCT_ROLES)
def product_form(product_id=None):
    product = None
    if product_id is not None:
        product = db.query_one("SELECT * FROM products WHERE id = ?", (product_id,))
        if product is None:
            abort(404)
    form = _product_display(product)
    errors = {}
    if request.method == "POST":
        data, errors = _read_product_form()
        form = {**request.form.to_dict(), "is_active": data["is_active"], "is_featured": data["is_featured"]}
        if not errors:
            values = (data["name"], data["description"], data["category"], data["price_cents"],
                      data["stock"], data["image"], data["is_active"], data["is_featured"])
            if product:
                db.execute("UPDATE products SET name = ?, description = ?, category = ?, price_cents = ?, "
                           "stock = ?, image = ?, is_active = ?, is_featured = ? WHERE id = ?",
                           values + (product_id,))
                log_event("admin_product_updated", product_id=product_id, price_cents=data["price_cents"])
            else:
                cur = db.execute("INSERT INTO products (name, description, category, price_cents, stock, "
                                 "image, is_active, is_featured) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", values)
                log_event("admin_product_created", product_id=cur.lastrowid)
            flash({"title": f"Product '{data['name']}' was saved."}, "success")
            return redirect(url_for("admin.products"))
    return render_template("admin/product_form.html", product=product, form=form,
                           errors=errors, images=product_images())


# ---------- Coupons (marketing, admin) ----------

@bp.get("/coupons")
@role_required(*COUPON_ROLES)
def coupons():
    rows = db.query_all("SELECT * FROM coupons ORDER BY is_active DESC, code")
    return render_template("admin/coupons.html", coupons=rows)


def _read_coupon_form(is_new):
    errors, data = {}, {}
    if is_new:
        data["code"], errors["code"] = validation.coupon_code(request.form.get("code"))
    data["description"], errors["description"] = validation.text(
        request.form.get("description"), "description", required=False)
    data["kind"] = request.form.get("kind", "")
    if data["kind"] not in ("percent", "fixed"):
        errors["kind"] = "Choose percent or fixed amount."
    if data["kind"] == "percent":
        data["value"], errors["value"] = validation.int_in_range(request.form.get("value"), 1, 100, "Percent")
    else:
        data["value"], errors["value"] = validation.money_to_cents(request.form.get("value"), "Amount")
    data["min_subtotal_cents"], errors["min_subtotal"] = validation.money_to_cents(
        request.form.get("min_subtotal", "0"), "Minimum cart total", low=0, required=False)
    data["min_subtotal_cents"] = data["min_subtotal_cents"] or 0
    data["max_discount_cents"], errors["max_discount"] = validation.money_to_cents(
        request.form.get("max_discount", ""), "Maximum discount", required=False)
    data["expires_ts"] = None
    expires_raw = request.form.get("expires", "").strip()
    if expires_raw:
        try:
            day = dt.date.fromisoformat(expires_raw)
            data["expires_ts"] = int(dt.datetime.combine(day, dt.time(23, 59, 59)).timestamp())
        except ValueError:
            errors["expires"] = "Use the date format YYYY-MM-DD."
    data["is_active"] = _checkbox("is_active")
    return data, {k: v for k, v in errors.items() if v}


@bp.route("/coupons/new", methods=["GET", "POST"])
@bp.route("/coupons/<code>/edit", methods=["GET", "POST"])
@role_required(*COUPON_ROLES)
def coupon_form(code=None):
    coupon = None
    if code is not None:
        coupon = db.query_one("SELECT * FROM coupons WHERE code = ?", (code,))
        if coupon is None:
            abort(404)
    form = _coupon_display(coupon)
    errors = {}
    if request.method == "POST":
        data, errors = _read_coupon_form(is_new=coupon is None)
        form = {**form, **request.form.to_dict(), "is_active": data["is_active"]}
        if not errors and coupon is None and db.query_one("SELECT 1 FROM coupons WHERE code = ?", (data["code"],)):
            errors["code"] = "A coupon with this code already exists."
        if not errors:
            values = (data["description"], data["kind"], data["value"], data["min_subtotal_cents"],
                      data["max_discount_cents"], data["is_active"], data["expires_ts"])
            if coupon:
                db.execute("UPDATE coupons SET description = ?, kind = ?, value = ?, min_subtotal_cents = ?, "
                           "max_discount_cents = ?, is_active = ?, expires_ts = ? WHERE code = ?",
                           values + (code,))
                log_event("admin_coupon_updated", code=code)
            else:
                db.execute("INSERT INTO coupons (description, kind, value, min_subtotal_cents, "
                           "max_discount_cents, is_active, expires_ts, code) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           values + (data["code"],))
                log_event("admin_coupon_created", code=data["code"])
            flash({"title": "The coupon was saved."}, "success")
            return redirect(url_for("admin.coupons"))
    return render_template("admin/coupon_form.html", coupon=coupon, form=form, errors=errors)


# ---------- Audit log (admin only, read-only) ----------

@bp.get("/audit")
@role_required("admin")
def audit():
    event, _err = validation.text(request.args.get("event", ""), "search", required=False)
    if event:
        rows = db.query_all("SELECT * FROM audit_log WHERE event = ? ORDER BY id DESC LIMIT 200", (event,))
    else:
        rows = db.query_all("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200")
    events = [r["event"] for r in db.query_all("SELECT DISTINCT event FROM audit_log ORDER BY event")]
    return render_template("admin/audit.html", rows=rows, events=events, event=event or "")
