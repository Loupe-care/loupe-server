from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

import httpx

from loupe_api.config import Settings

STRIPE_API_BASE = "https://api.stripe.com/v1"


class StripeError(RuntimeError):
    pass


def compute_stripe_signature(payload: bytes, secret: str, timestamp: int) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + payload
    sig = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()
    return f"t={timestamp},v1={sig}"


def verify_stripe_webhook_signature(
    payload: bytes,
    sig_header: str | None,
    secret: str,
    tolerance_seconds: int = 300,
) -> bool:
    """Verify a Stripe-Signature header (`t=<ts>,v1=<hex>`) using constant-time HMAC-SHA256."""
    if not sig_header or not secret:
        return False

    parts: dict[str, list[str]] = {}
    for item in sig_header.split(","):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        parts.setdefault(k.strip(), []).append(v.strip())

    timestamps = parts.get("t")
    v1_sigs = parts.get("v1")
    if not timestamps or not v1_sigs:
        return False

    try:
        ts = int(timestamps[0])
    except ValueError:
        return False

    if tolerance_seconds > 0 and abs(int(time.time()) - ts) > tolerance_seconds:
        return False

    signed_payload = f"{ts}.".encode("utf-8") + payload
    expected = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()

    return any(hmac.compare_digest(expected, candidate) for candidate in v1_sigs)


def build_hardware_checkout_params(
    *,
    settings: Settings,
    customer_email: str,
    currency: str = "EUR",
    quantity: int = 1,
    success_url: str | None = None,
    cancel_url: str | None = None,
    user_id: str | None = None,
) -> dict[str, str]:
    """Build Stripe Checkout Session form params for Loupe hardware (€349 / $349 one-time)
    with automatic_tax, tax_id_collection, invoice_creation, and shipping_address_collection.
    """
    curr = currency.upper()
    if curr not in ("EUR", "USD"):
        raise StripeError(f"Unsupported currency: {currency} (must be EUR or USD)")
    price_id = (
        settings.stripe_hardware_price_id_usd
        if curr == "USD"
        else settings.stripe_hardware_price_id
    )
    params = {
        "mode": "payment",
        "currency": curr.lower(),
        "customer_email": customer_email,
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": str(quantity),
        "automatic_tax[enabled]": "true",
        "tax_id_collection[enabled]": "true",
        "invoice_creation[enabled]": "true",
        "shipping_address_collection[allowed_countries][0]": "US",
        "shipping_address_collection[allowed_countries][1]": "FR",
        "shipping_address_collection[allowed_countries][2]": "DE",
        "shipping_address_collection[allowed_countries][3]": "GB",
        "shipping_address_collection[allowed_countries][4]": "CA",
        "success_url": success_url or f"{settings.app_base_url}/checkout/success?session_id={{CHECKOUT_SESSION_ID}}",
        "cancel_url": cancel_url or f"{settings.app_base_url}/checkout/cancel",
        "metadata[sku]": "LOUPE-V1-STD",
        "metadata[currency]": curr,
    }
    if user_id:
        params["metadata[user_id]"] = user_id
    return params


def build_subscription_checkout_params(
    *,
    settings: Settings,
    customer_id: str | None,
    customer_email: str,
    currency: str = "EUR",
    tier: str = "cloud_pro",
    success_url: str | None = None,
    cancel_url: str | None = None,
    user_id: str | None = None,
) -> dict[str, str]:
    curr = currency.upper()
    if curr not in ("EUR", "USD"):
        raise StripeError(f"Unsupported currency: {currency} (must be EUR or USD)")
    if tier == "ai_only":
        price_id = (
            settings.stripe_ai_only_price_id_usd
            if curr == "USD"
            else settings.stripe_ai_only_price_id
        )
    else:
        price_id = (
            settings.stripe_pro_price_id_usd
            if curr == "USD"
            else settings.stripe_pro_price_id
        )
    params = {
        "mode": "subscription",
        "currency": curr.lower(),
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": "1",
        "automatic_tax[enabled]": "true",
        "tax_id_collection[enabled]": "true",
        "success_url": success_url or f"{settings.app_base_url}/billing/success",
        "cancel_url": cancel_url or f"{settings.app_base_url}/billing/cancel",
        "metadata[tier]": tier,
        "metadata[currency]": curr,
    }
    if customer_id:
        params["customer"] = customer_id
    else:
        params["customer_email"] = customer_email
    if user_id:
        params["metadata[user_id]"] = user_id
    return params


def create_checkout_session(
    params: dict[str, str],
    settings: Settings,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    if not settings.stripe_api_key:
        raise StripeError("STRIPE_API_KEY is not configured")
    client = http_client or httpx.Client(timeout=15.0)
    close_after = http_client is None
    try:
        resp = client.post(
            f"{STRIPE_API_BASE}/checkout/sessions",
            data=params,
            auth=(settings.stripe_api_key, ""),
        )
        if resp.status_code >= 400:
            raise StripeError(f"Stripe checkout error ({resp.status_code}): {resp.text}")
        return resp.json()
    finally:
        if close_after:
            client.close()


def create_customer_portal_session(
    *,
    customer_id: str,
    return_url: str,
    settings: Settings,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    if not settings.stripe_api_key:
        raise StripeError("STRIPE_API_KEY is not configured")
    client = http_client or httpx.Client(timeout=15.0)
    close_after = http_client is None
    try:
        resp = client.post(
            f"{STRIPE_API_BASE}/billing_portal/sessions",
            data={"customer": customer_id, "return_url": return_url},
            auth=(settings.stripe_api_key, ""),
        )
        if resp.status_code >= 400:
            raise StripeError(f"Stripe portal error ({resp.status_code}): {resp.text}")
        return resp.json()
    finally:
        if close_after:
            client.close()
