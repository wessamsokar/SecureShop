"""End-to-end tests for all Stage 2 features."""
import requests

from tests.conftest import LiveServer, login_as


def test_registration_confirmation_login_logout(server):
    s = requests.Session()
    r = s.post(
        f"{server.base_url}/register",
        data={
            "full_name": "Bob Tester",
            "email": "bob@example.com",
            "password": "Green-Mountain-2026!",
            "password_confirm": "Green-Mountain-2026!",
        },
    )
    assert r.status_code == 200
    assert "Check your inbox" in r.text

    # Unconfirmed user cannot log in yet
    r = s.post(f"{server.base_url}/login", data={"email": "bob@example.com", "password": "Green-Mountain-2026!"})
    assert "confirm your email" in r.text.lower()

    # Fetch confirmation link from dev inbox
    emails = s.get(f"{server.base_url}/dev/inbox.json", params={"to": "bob@example.com"}).json()
    assert len(emails) == 1
    link = emails[0]["link"]

    r = s.get(link)
    assert "Your account is confirmed" in r.text

    # Now login and logout work
    login_as(s, server.base_url, "bob@example.com", "Green-Mountain-2026!")
    r = s.post(f"{server.base_url}/logout")
    assert "You are logged out" in r.text


def test_catalog_search_filter_and_detail(server):
    r = requests.get(f"{server.base_url}/")
    assert r.status_code == 200
    assert "SecureShop" in r.text

    r = requests.get(f"{server.base_url}/products", params={"q": "Mug", "category": "Kitchen"})
    assert r.status_code == 200
    assert "Pour-Over Ceramic Mug" in r.text
    assert "Leather Jacket" not in r.text

    r = requests.get(f"{server.base_url}/products/1")
    assert r.status_code == 200
    assert "Heritage Leather Jacket" in r.text


def test_newsletter_issues_signup30_and_checkout_flow(server):
    s = requests.Session()

    # Newsletter signup
    r = s.post(f"{server.base_url}/newsletter", data={"email": "newfan@example.com"})
    assert "Thanks for signing up" in r.text
    inbox = s.get(f"{server.base_url}/dev/inbox.json", params={"to": "newfan@example.com"}).json()
    assert "SIGNUP30" in inbox[0]["body"]

    # Login as Alice ($100.00 credit)
    login_as(s, server.base_url, "alice@secureshop.test", "Alice-Shop-2026!")

    # Add mug ($12.50, product_id=2) x 2 = $25.00
    s.post(f"{server.base_url}/cart/add", data={"product_id": "2", "quantity": "2"})
    r = s.get(f"{server.base_url}/cart")
    assert "$25.00" in r.text

    # Apply NEWCUST5 ($5 off -> $20.00)
    r = s.post(f"{server.base_url}/cart/coupon", data={"code": "NEWCUST5"})
    assert "Coupon NEWCUST5 applied" in r.text
    assert "$20.00" in r.text

    # Update quantity to 1 ($12.50 - $5.00 = $7.50)
    r = s.post(f"{server.base_url}/cart/update", data={"product_id": "2", "quantity": "1"})
    assert "$7.50" in r.text

    # Review -> Create order -> Pay -> Confirmation
    r = s.post(f"{server.base_url}/checkout", allow_redirects=False)
    assert r.status_code == 302
    pay_url = r.headers["Location"]
    order_id = pay_url.split("/orders/")[1].split("/pay")[0]

    r = s.post(f"{server.base_url}/orders/{order_id}/pay")
    assert r.status_code == 200
    assert "PAID" in r.text
    assert "$7.50" in r.text

    # Order appears in account history and credit was reduced ($100.00 - $7.50 = $92.50)
    r = s.get(f"{server.base_url}/account")
    assert "$92.50" in r.text
    r = s.get(f"{server.base_url}/account/orders")
    assert order_id in r.text


def test_account_profile_and_password_change(server):
    s = requests.Session()
    login_as(s, server.base_url, "alice@secureshop.test", "Alice-Shop-2026!")

    r = s.post(
        f"{server.base_url}/account/profile",
        data={"full_name": "Alice H.", "address": "10 Nile St", "phone": "+20 100 000 0000"},
    )
    assert "Your profile was saved" in r.text

    r = s.post(
        f"{server.base_url}/account/password",
        data={
            "current_password": "Alice-Shop-2026!",
            "new_password": "Cedar-Bridge-2026!",
            "new_password_confirm": "Cedar-Bridge-2026!",
        },
    )
    assert "Your password was changed" in r.text

    s.post(f"{server.base_url}/logout")
    login_as(s, server.base_url, "alice@secureshop.test", "Cedar-Bridge-2026!")


def test_admin_least_privilege_and_separation_of_duties(server):
    # Catalog manager can open products, not users or coupons
    cat = requests.Session()
    login_as(cat, server.base_url, "catalog@secureshop.test", "Catalog-Shop-2026!")
    assert cat.get(f"{server.base_url}/admin/products").status_code == 200
    assert cat.get(f"{server.base_url}/admin/users").status_code == 403
    assert cat.get(f"{server.base_url}/admin/coupons").status_code == 403

    # Admin cannot change own role or store credit
    adm = requests.Session()
    login_as(adm, server.base_url, "admin@secureshop.test", "Admin-Shop-2026!")
    r = adm.post(
        f"{server.base_url}/admin/users/2",
        data={"role": "admin", "credit": "500.00", "is_active": "1", "is_confirmed": "1"},
    )
    assert "cannot change your own" in r.text.lower()

    # Admin can add a coupon
    r = adm.post(
        f"{server.base_url}/admin/coupons/new",
        data={"code": "WINTER10", "description": "10% off", "kind": "percent", "value": "10", "is_active": "1"},
    )
    assert "WINTER10" in r.text


def test_dev_inbox_disabled_in_prod(tmp_path):
    srv = LiveServer(tmp_path, env="prod").start()
    try:
        r = requests.get(f"{srv.base_url}/dev/inbox")
        assert r.status_code == 404
    finally:
        srv.stop()
