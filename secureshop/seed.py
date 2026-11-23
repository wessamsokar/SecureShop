"""Demo data: test accounts, products and coupons."""
import json

from . import db
from .passwords import hash_password
from .security.t06_keystroke import DEFAULT_PROFILE
from .security.t07_context_passkey import demo_public_pem_for

USERS = [
    # email, name, password, role, store credit in cents, totp_secret
    ("alice@secureshop.test", "Alice Hassan", "Alice-Shop-2026!", "customer", 100_00, None),
    ("admin@secureshop.test", "Omar Admin", "Admin-Shop-2026!", "admin", 0, "JBSWY3DPEHPK3PXP"),
    ("catalog@secureshop.test", "Mona Catalog", "Catalog-Shop-2026!", "catalog_manager", 0, None),
    ("marketing@secureshop.test", "Karim Marketing", "Marketing-Shop-2026!", "marketing", 0, None),
]

PRODUCTS = [
    # name, category, price cents, stock, image, featured, description
    ("Heritage Leather Jacket", "Apparel", 1337_00, 3, "jacket.svg", 1,
     "Hand-stitched full-grain leather with a warm quilted lining. Our most expensive item."),
    ("Pour-Over Ceramic Mug", "Kitchen", 12_50, 40, "mug.svg", 1,
     "A heavy stoneware mug with a matte glaze. Keeps coffee warm for longer."),
    ("Linen Notebook A5", "Stationery", 8_00, 60, "notebook.svg", 1,
     "120 dotted pages of thick paper in a soft linen cover."),
    ("Canvas Tote Bag", "Bags", 15_00, 35, "tote.svg", 1,
     "Strong cotton canvas tote with an inside pocket for your keys."),
    ("Wool Beanie", "Apparel", 18_00, 25, "beanie.svg", 0,
     "Soft merino wool beanie, one size, in deep teal."),
    ("Desk Succulent", "Home", 9_50, 30, "plant.svg", 1,
     "A small, easy plant in a clay pot. Needs water once a week."),
    ("Wired Earbuds", "Tech", 24_00, 20, "earbuds.svg", 0,
     "Clear sound, a built-in microphone and a tangle-free cable."),
    ("Enamel Pin Set", "Accessories", 6_00, 50, "pins.svg", 0,
     "Three enamel pins: a padlock, a key and a shopping bag."),
]

COUPONS = [
    # code, description, kind, value, min subtotal cents, max discount cents
    ("NEWCUST5", "$5 off for new customers", "fixed", 5_00, 0, None),
    ("SIGNUP30", "30% off from the newsletter", "percent", 30, 0, None),
]


def seed_demo_data():
    profile_json = json.dumps(DEFAULT_PROFILE)
    for email, name, password, role, credit, totp_secret in USERS:
        db.execute(
            "INSERT INTO users (email, full_name, password_hash, role, is_confirmed, "
            "store_credit_cents, totp_secret, keystroke_profile, passkey_public_pem) "
            "VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)",
            (email, name, hash_password(password), role, credit, totp_secret,
             profile_json, demo_public_pem_for(email)),
        )
    for name, category, price, stock, image, featured, description in PRODUCTS:
        db.execute(
            "INSERT INTO products (name, category, price_cents, stock, image, is_featured, description) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, category, price, stock, image, featured, description),
        )
    for code, description, kind, value, min_sub, max_disc in COUPONS:
        db.execute(
            "INSERT INTO coupons (code, description, kind, value, min_subtotal_cents, max_discount_cents) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (code, description, kind, value, min_sub, max_disc),
        )
