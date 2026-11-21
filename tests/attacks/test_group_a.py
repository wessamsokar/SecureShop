"""Attack tests for Stage 3 Group A (Topics 1-4): naive succeeds, secure fails."""
import requests

from tests.conftest import LiveServer, login_as
from tests.evidence import record


def _buy_jacket_with_tampered_price(base_url):
    s = requests.Session()
    login_as(s, base_url, "alice@secureshop.test", "Alice-Shop-2026!")
    # Product 1 is Heritage Leather Jacket ($1337.00), Alice only has $100.00 credit.
    s.post(f"{base_url}/cart/add", data={"product_id": "1", "quantity": "1", "price": "1.00"})
    cart_html = s.get(f"{base_url}/cart").text
    r = s.post(f"{base_url}/checkout", allow_redirects=False)
    pay_url = r.headers["Location"]
    order_id = pay_url.split("/orders/")[1].split("/pay")[0]
    pay_res = s.post(f"{base_url}/orders/{order_id}/pay")
    return {
        "cart_has_1_dollar": "$1.00" in cart_html,
        "paid": "PAID" in pay_res.text and "Thank you" in pay_res.text,
        "status_code": pay_res.status_code,
    }


def test_t01_client_trust(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="client_trust").start()
    try:
        naive_res = _buy_jacket_with_tampered_price(naive_srv.base_url)
        assert naive_res["cart_has_1_dollar"] is True
        assert naive_res["paid"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _buy_jacket_with_tampered_price(sec_srv.base_url)
        assert sec_res["cart_has_1_dollar"] is False
        assert sec_res["paid"] is False
    finally:
        sec_srv.stop()

    record("t01_client_trust", "Topic 1: Excessive trust in client-side controls", naive_res, sec_res)


def _alternate_coupons_attack(base_url):
    s = requests.Session()
    login_as(s, base_url, "alice@secureshop.test", "Alice-Shop-2026!")
    # Add $1337.00 jacket
    s.post(f"{base_url}/cart/add", data={"product_id": "1", "quantity": "1"})
    # Alternate SIGNUP30 and NEWCUST5 5 times to stack huge discounts
    for _ in range(4):
        s.post(f"{base_url}/cart/coupon", data={"code": "SIGNUP30"})
        s.post(f"{base_url}/cart/coupon", data={"code": "NEWCUST5"})
    cart_html = s.get(f"{base_url}/cart").text
    r = s.post(f"{base_url}/checkout", allow_redirects=False)
    pay_url = r.headers["Location"]
    order_id = pay_url.split("/orders/")[1].split("/pay")[0]
    pay_res = s.post(f"{base_url}/orders/{order_id}/pay")
    return {
        "total_zero": "$0.00" in cart_html,
        "paid": "PAID" in pay_res.text and "Thank you" in pay_res.text,
    }


def test_t02_coupons(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="coupons").start()
    try:
        naive_res = _alternate_coupons_attack(naive_srv.base_url)
        assert naive_res["total_zero"] is True
        assert naive_res["paid"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _alternate_coupons_attack(sec_srv.base_url)
        assert sec_res["total_zero"] is False
        assert sec_res["paid"] is False
    finally:
        sec_srv.stop()

    record("t02_coupons", "Topic 2: Flawed enforcement of business rules (coupons)", naive_res, sec_res)


def _overlong_admin_domain_attack(base_url):
    s = requests.Session()
    # 238 'a's + '@dontwannacry.com' = 255 chars; '.evil.com' makes it 264 chars (> 254).
    email = ("a" * 238) + "@dontwannacry.com.evil.com"
    reg = s.post(
        f"{base_url}/register",
        data={
            "full_name": "Mallory",
            "email": email,
            "password": "Silver-Cloud-2026!",
            "password_confirm": "Silver-Cloud-2026!",
        },
    )
    registered = "Check your inbox" in reg.text
    admin_status = None
    if registered:
        inbox = s.get(f"{base_url}/dev/inbox.json").json()
        link = inbox[0]["link"]
        truncated_email = inbox[0]["to_addr"]
        s.get(link)
        login_as(s, base_url, truncated_email, "Silver-Cloud-2026!")
        admin_status = s.get(f"{base_url}/admin/users", allow_redirects=False).status_code
    return {
        "registered": registered,
        "admin_users_status": admin_status,
        "got_admin": admin_status == 200,
    }


def test_t03_input_handling(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="input").start()
    try:
        naive_res = _overlong_admin_domain_attack(naive_srv.base_url)
        assert naive_res["registered"] is True
        assert naive_res["got_admin"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _overlong_admin_domain_attack(sec_srv.base_url)
        assert sec_res["registered"] is False
        assert sec_res["got_admin"] is False
    finally:
        sec_srv.stop()

    record("t03_input_handling", "Topic 3: Inconsistent handling of exceptional input", naive_res, sec_res)


def _skip_payment_workflow_attack(base_url):
    s = requests.Session()
    login_as(s, base_url, "alice@secureshop.test", "Alice-Shop-2026!")
    # Jacket ($1337) > Alice's $100 credit
    s.post(f"{base_url}/cart/add", data={"product_id": "1", "quantity": "1"})
    r = s.post(f"{base_url}/checkout", allow_redirects=False)
    pay_url = r.headers["Location"]
    order_id = pay_url.split("/orders/")[1].split("/pay")[0]
    # Skip payment and hit confirmation directly with ?order-confirmed=true
    conf = s.get(f"{base_url}/orders/{order_id}/confirmation?order-confirmed=true")
    return {
        "confirmed_without_paying": "Thank you" in conf.text and "PAID" in conf.text,
        "final_url": conf.url,
    }


def test_t04_workflow(tmp_path):
    naive_srv = LiveServer(tmp_path / "naive", naive="workflow").start()
    try:
        naive_res = _skip_payment_workflow_attack(naive_srv.base_url)
        assert naive_res["confirmed_without_paying"] is True
    finally:
        naive_srv.stop()

    sec_srv = LiveServer(tmp_path / "secure", naive="").start()
    try:
        sec_res = _skip_payment_workflow_attack(sec_srv.base_url)
        assert sec_res["confirmed_without_paying"] is False
    finally:
        sec_srv.stop()

    record("t04_workflow", "Topic 4: Insufficient workflow validation", naive_res, sec_res)


def test_group_a_extra_places(tmp_path):
    """Verify extra places for Topics 1-4 in secure mode."""
    srv = LiveServer(tmp_path, naive="").start()
    try:
        s = requests.Session()
        # Topic 3: role=admin in /register form is ignored
        s.post(f"{srv.base_url}/register", data={
            "full_name": "Eve",
            "email": "eve@example.com",
            "password": "Purple-River-2026!",
            "password_confirm": "Purple-River-2026!",
            "role": "admin",
        })
        inbox = s.get(f"{srv.base_url}/dev/inbox.json", params={"to": "eve@example.com"}).json()
        s.get(inbox[0]["link"])
        login_as(s, srv.base_url, "eve@example.com", "Purple-River-2026!")
        assert s.get(f"{srv.base_url}/admin/users").status_code == 403

        # Topic 1: price tamper on /cart/update is ignored
        alice = requests.Session()
        login_as(alice, srv.base_url, "alice@secureshop.test", "Alice-Shop-2026!")
        alice.post(f"{srv.base_url}/cart/add", data={"product_id": "2", "quantity": "1"})
        alice.post(f"{srv.base_url}/cart/update", data={"product_id": "2", "quantity": "1", "price": "0.01"})
        assert "$12.50" in alice.get(f"{srv.base_url}/cart").text

        # Topic 2: same coupon cannot be redeemed on a second order
        alice.post(f"{srv.base_url}/cart/coupon", data={"code": "NEWCUST5"})
        pay1 = alice.post(f"{srv.base_url}/checkout", allow_redirects=False).headers["Location"]
        order1 = pay1.split("/orders/")[1].split("/pay")[0]
        assert "PAID" in alice.post(f"{srv.base_url}/orders/{order1}/pay").text

        alice.post(f"{srv.base_url}/cart/add", data={"product_id": "2", "quantity": "1"})
        r_dup = alice.post(f"{srv.base_url}/cart/coupon", data={"code": "NEWCUST5"})
        assert "already used" in r_dup.text.lower()

        # Topic 4: replaying pay on PAID order does not charge twice, and Eve gets 404 on Alice's order
        bal_before = alice.get(f"{srv.base_url}/account").text
        alice.post(f"{srv.base_url}/orders/{order1}/pay")
        bal_after = alice.get(f"{srv.base_url}/account").text
        assert bal_before == bal_after
        assert s.get(f"{srv.base_url}/orders/{order1}/confirmation").status_code == 404
    finally:
        srv.stop()
