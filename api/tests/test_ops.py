from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient

from loupe_api.routers.ops.stripe_client import (
    build_hardware_checkout_params,
    compute_stripe_signature,
)
from tests.conftest import auth_headers, create_user_with_role, make_device_crypto


def test_ops_end_to_end_factory_stripe_fulfillment_rma_lookup_and_dashboard(
    ops_client: TestClient, app_ops, factory_ca_keypair
):
    ca_priv, _, _ = factory_ca_keypair

    # Capabilities advertises ops_enabled=True
    cap = ops_client.get("/api/v1/capabilities").json()
    assert cap["ops_enabled"] is True

    # Seed admin, factory, and customer users
    create_user_with_role(
        app_ops, email="admin@loupe.care", password="AdminPassword123!", role="admin"
    )
    create_user_with_role(
        app_ops, email="jig@loupe.care", password="FactoryPassword123!", role="factory"
    )
    customer = create_user_with_role(
        app_ops, email="buyer@example.com", password="BuyerPassword123!", role="user"
    )

    admin_hdrs = auth_headers(ops_client, "admin@loupe.care", "AdminPassword123!")
    factory_hdrs = auth_headers(ops_client, "jig@loupe.care", "FactoryPassword123!")
    buyer_hdrs = auth_headers(ops_client, "buyer@example.com", "BuyerPassword123!")

    # 1. Factory registers two calibrated Loupes (in_stock)
    dev_a = make_device_crypto(ca_priv, serial="LOUPE-D2-001001")
    dev_b = make_device_crypto(ca_priv, serial="LOUPE-D2-001002")

    # Regular user cannot call factory register
    assert (
        ops_client.post(
            "/api/v1/admin/factory/register",
            headers=buyer_hdrs,
            json={"device_cert": dev_a.cert, "batch_id": "BATCH-2026-01", "qc_passed": True},
        ).status_code
        == 403
    )

    for dev in (dev_a, dev_b):
        reg = ops_client.post(
            "/api/v1/admin/factory/register",
            headers=factory_hdrs,
            json={
                "device_cert": dev.cert,
                "batch_id": "BATCH-2026-01",
                "qc_passed": True,
                "firmware_version": "1.0.0",
            },
        )
        assert reg.status_code == 201, reg.text
        assert reg.json()["lifecycle_status"] == "in_stock"

    # 2. Verify Stripe checkout helper builds tax/invoice/shipping params for EUR and USD
    checkout_params_eur = build_hardware_checkout_params(
        settings=app_ops.state.settings,
        customer_email="buyer@example.com",
        currency="EUR",
        quantity=1,
    )
    assert checkout_params_eur["currency"] == "eur"
    assert checkout_params_eur["automatic_tax[enabled]"] == "true"
    assert checkout_params_eur["tax_id_collection[enabled]"] == "true"
    assert checkout_params_eur["invoice_creation[enabled]"] == "true"

    checkout_params_usd = build_hardware_checkout_params(
        settings=app_ops.state.settings,
        customer_email="us-buyer@example.com",
        currency="USD",
        quantity=1,
    )
    assert checkout_params_usd["currency"] == "usd"
    assert checkout_params_usd["line_items[0][price]"] == app_ops.state.settings.stripe_hardware_price_id_usd

    # 3. Stripe webhook: invalid signature rejected (400)
    event_checkout = {
        "id": "evt_checkout_1",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": "cs_test_12345",
                "invoice": "in_test_999",
                "customer": "cus_test_buyer",
                "mode": "payment",
                "currency": "eur",
                "amount_total": 34900,
                "customer_details": {
                    "email": "buyer@example.com",
                    "name": "Jane Buyer",
                    "tax_ids": [{"type": "eu_vat", "value": "FR12345678901"}],
                },
                "shipping_details": {
                    "name": "Jane Buyer",
                    "address": {
                        "line1": "10 Rue de Rivoli",
                        "city": "Paris",
                        "postal_code": "75001",
                        "country": "FR",
                    },
                },
                "metadata": {"sku": "LOUPE-V1-STD", "quantity": "1"},
            }
        },
    }
    raw_checkout = json.dumps(event_checkout).encode("utf-8")
    bad_wh = ops_client.post(
        "/api/v1/stripe/webhook",
        content=raw_checkout,
        headers={"Stripe-Signature": "t=12345,v1=deadbeef"},
    )
    assert bad_wh.status_code == 400

    # Valid Stripe webhook creates paid order + binds stripe_customer_id
    sig = compute_stripe_signature(
        raw_checkout, app_ops.state.settings.stripe_webhook_secret, int(time.time())
    )
    ok_wh = ops_client.post(
        "/api/v1/stripe/webhook",
        content=raw_checkout,
        headers={"Stripe-Signature": sig},
    )
    assert ok_wh.status_code == 200, ok_wh.text

    # Subscription webhook updates user tier/status
    event_sub = {
        "id": "evt_sub_1",
        "type": "customer.subscription.created",
        "data": {
            "object": {
                "customer": "cus_test_buyer",
                "status": "active",
                "metadata": {"tier": "cloud_pro"},
            }
        },
    }
    raw_sub = json.dumps(event_sub).encode("utf-8")
    sub_sig = compute_stripe_signature(
        raw_sub, app_ops.state.settings.stripe_webhook_secret, int(time.time())
    )
    assert (
        ops_client.post(
            "/api/v1/stripe/webhook",
            content=raw_sub,
            headers={"Stripe-Signature": sub_sig},
        ).status_code
        == 200
    )

    # 4. Fulfillment: list orders -> pack/scan device -> export CSV -> ship
    orders = ops_client.get("/api/v1/admin/orders?status=paid", headers=admin_hdrs).json()
    assert len(orders) == 1
    order_id = orders[0]["id"]
    assert orders[0]["company_vat_id"] == "FR12345678901"

    packed = ops_client.post(
        f"/api/v1/admin/orders/{order_id}/pack",
        headers=admin_hdrs,
        json={"serial_number": "LOUPE-D2-001001"},
    )
    assert packed.status_code == 200, packed.text
    assert packed.json()["status"] == "packed"

    csv_resp = ops_client.get("/api/v1/admin/orders/export-csv", headers=admin_hdrs)
    assert csv_resp.status_code == 200
    assert "buyer@example.com" in csv_resp.text

    shipped = ops_client.post(
        f"/api/v1/admin/orders/{order_id}/ship",
        headers=admin_hdrs,
        json={"carrier": "DHL", "tracking_number": "DHL-987654321"},
    )
    assert shipped.status_code == 200
    assert shipped.json()["status"] == "shipped"
    assert shipped.json()["tracking_number"] == "DHL-987654321"

    # 5. Customer claims shipped device
    ch = ops_client.post("/api/v1/devices/challenge", headers=buyer_hdrs).json()
    claim = ops_client.post(
        "/api/v1/devices/claim",
        headers=buyer_hdrs,
        json={
            "challenge_id": ch["challenge_id"],
            "device_cert": dev_a.cert,
            "counter": 1,
            "sig_b64": dev_a.sign_challenge(ch["nonce_b64"], counter=1),
        },
    )
    assert claim.status_code == 200

    # 6. RMA state machine: requested -> approved -> label_sent -> received -> inspected -> replaced
    rma_create = ops_client.post(
        "/api/v1/admin/rmas",
        headers=admin_hdrs,
        json={
            "user_id": str(customer.id),
            "device_serial": "LOUPE-D2-001001",
            "order_id": order_id,
            "reason": "LED ring flicker on 405nm channel",
        },
    )
    assert rma_create.status_code == 201, rma_create.text
    rma_id = rma_create.json()["id"]

    # Invalid jump requested -> inspected fails (409)
    bad_jump = ops_client.post(
        f"/api/v1/admin/rmas/{rma_id}/transition",
        headers=admin_hdrs,
        json={"target_status": "inspected"},
    )
    assert bad_jump.status_code == 409

    for step in (
        {"target_status": "approved"},
        {"target_status": "label_sent", "return_tracking_number": "RET-111"},
        {"target_status": "received"},
        {"target_status": "inspected", "inspection_notes": "Confirmed driver fault"},
        {"target_status": "replaced", "replacement_serial": "LOUPE-D2-001002"},
    ):
        tr = ops_client.post(
            f"/api/v1/admin/rmas/{rma_id}/transition",
            headers=admin_hdrs,
            json=step,
        )
        assert tr.status_code == 200, tr.text

    assert tr.json()["status"] == "replaced"
    assert tr.json()["replacement_device_id"] is not None

    # 7. Customer Support Lookup endpoint
    lookup = ops_client.get(
        "/api/v1/admin/customer-lookup?email=buyer@example.com",
        headers=admin_hdrs,
    )
    assert lookup.status_code == 200
    ldata = lookup.json()
    assert ldata["user"]["subscription_tier"] == "cloud_pro"
    assert ldata["user"]["subscription_status"] == "active"
    assert len(ldata["orders"]) == 1
    assert len(ldata["rmas"]) == 1

    # 8. Server-rendered /admin HTML Dashboard
    dash = ops_client.get("/admin?email=buyer@example.com")
    assert dash.status_code == 200
    assert "text/html" in dash.headers["content-type"]
    assert "Loupe" in dash.text
    assert "buyer@example.com" in dash.text
    assert "LOUPE-D2-001001" in dash.text
