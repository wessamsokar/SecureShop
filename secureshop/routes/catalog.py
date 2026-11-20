"""Home page, product list with search/filter, product detail."""
from flask import Blueprint, abort, render_template, request

from .. import db, validation
from ..security import x02_xss_output

bp = Blueprint("catalog", __name__)

# Sort options: the user picks a key, the SQL text is fixed here (never from input).
SORTS = {
    "featured": ("Featured", "is_featured DESC, name ASC"),
    "name": ("Name A-Z", "name ASC"),
    "price_asc": ("Price: low to high", "price_cents ASC"),
    "price_desc": ("Price: high to low", "price_cents DESC"),
    "newest": ("Newest", "created_at DESC, id DESC"),
}


def categories():
    rows = db.query_all("SELECT DISTINCT category FROM products WHERE is_active = 1 ORDER BY category")
    return [r["category"] for r in rows]


def like_escape(text):
    """Make % and _ normal characters in a LIKE search."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@bp.get("/")
def home():
    featured = db.query_all(
        "SELECT * FROM products WHERE is_active = 1 AND is_featured = 1 ORDER BY name LIMIT 6")
    newest = db.query_all(
        "SELECT * FROM products WHERE is_active = 1 ORDER BY created_at DESC, id DESC LIMIT 4")
    return render_template("shop/home.html", featured=featured, newest=newest, categories=categories())


@bp.get("/products")
def products():
    errors = []
    all_categories = categories()

    q, err = validation.text(request.args.get("q", ""), "search", required=False, label="Search")
    if err:
        errors.append(err)
        q = ""
    category = request.args.get("category", "")
    if category and category not in all_categories:
        errors.append("That category does not exist. Showing all categories.")
        category = ""
    min_cents, err = validation.money_to_cents(request.args.get("min", ""), "Minimum price", low=0, required=False)
    if err:
        errors.append(err)
    max_cents, err = validation.money_to_cents(request.args.get("max", ""), "Maximum price", low=0, required=False)
    if err:
        errors.append(err)
    sort = request.args.get("sort", "featured")
    if sort not in SORTS:
        sort = "featured"

    where, params = ["is_active = 1"], []
    if q:
        where.append("(name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')")
        params += [f"%{like_escape(q)}%"] * 2
    if category:
        where.append("category = ?")
        params.append(category)
    if min_cents is not None:
        where.append("price_cents >= ?")
        params.append(min_cents)
    if max_cents is not None:
        where.append("price_cents <= ?")
        params.append(max_cents)

    sql = f"SELECT * FROM products WHERE {' AND '.join(where)} ORDER BY {SORTS[sort][1]}"
    items = db.query_all(sql, params)
    return render_template(
        "shop/products.html", products=items, errors=errors, q=x02_xss_output.format_search_query(q), category=category,
        min_value=request.args.get("min", "") if min_cents is not None else "",
        max_value=request.args.get("max", "") if max_cents is not None else "",
        sort=sort, sorts=SORTS, categories=all_categories,
    )


@bp.get("/products/<int:product_id>")
def product_detail(product_id):
    product = db.query_one("SELECT * FROM products WHERE id = ? AND is_active = 1", (product_id,))
    if product is None:
        abort(404)
    related = db.query_all(
        "SELECT * FROM products WHERE is_active = 1 AND category = ? AND id != ? LIMIT 3",
        (product["category"], product_id))
    return render_template("shop/product_detail.html", product=product, related=related)
