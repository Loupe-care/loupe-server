from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from loupe_api.config import Settings
from loupe_api.db import Order, OrderItem, RMA, User
from loupe_api.mailer import send_order_confirmation_email
from loupe_api.routers.ops.stripe_client import (
    StripeError,
    build_hardware_checkout_params,
    build_subscription_checkout_params,
    create_checkout_session,
    create_customer_portal_session,
    verify_stripe_webhook_signature,
)
from loupe_api.schemas import CheckoutSessionRequest, PortalSessionRequest
from loupe_api.security import get_app_settings, get_current_user, get_db

router = APIRouter(prefix="/api/v1", tags=["billing-stripe"])


@router.post("/billing/checkout")
def create_billing_checkout(
    body: CheckoutSessionRequest,
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    if body.kind == "hardware":
        params = build_hardware_checkout_params(
            settings=settings,
            customer_email=current_user.email,
            currency=body.currency,
            quantity=body.quantity,
            success_url=body.success_url,
            cancel_url=body.cancel_url,
            user_id=str(current_user.id),
        )
    else:
        tier = "ai_only" if body.kind == "ai_only" else "cloud_pro"
        params = build_subscription_checkout_params(
            settings=settings,
            customer_id=current_user.stripe_customer_id,
            customer_email=current_user.email,
            currency=body.currency,
            tier=tier,
            success_url=body.success_url,
            cancel_url=body.cancel_url,
            user_id=str(current_user.id),
        )
    try:
        session = create_checkout_session(params, settings)
    except StripeError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)
        ) from exc
    return {"id": session.get("id"), "url": session.get("url")}


@router.post("/billing/portal")
def create_billing_portal(
    body: PortalSessionRequest | None = None,
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    if not current_user.stripe_customer_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User has no linked Stripe customer ID",
        )
    return_url = (body.return_url if body and body.return_url else None) or (
        f"{settings.app_base_url}/account"
    )
    try:
        portal = create_customer_portal_session(
            customer_id=current_user.stripe_customer_id,
            return_url=return_url,
            settings=settings,
        )
    except StripeError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)
        ) from exc
    return {"id": portal.get("id"), "url": portal.get("url")}


@router.post("/stripe/webhook")
async def stripe_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    stripe_signature: str | None = Header(default=None, alias="Stripe-Signature"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    payload = await request.body()
    if not verify_stripe_webhook_signature(
        payload, stripe_signature, settings.stripe_webhook_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid Stripe webhook signature",
        )

    try:
        event = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc

    event_type = event.get("type", "")
    obj = event.get("data", {}).get("object", {})

    created_order: Order | None = None
    if event_type == "checkout.session.completed":
        created_order = _handle_checkout_completed(db, obj)
    elif event_type in (
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
    ):
        _handle_subscription_event(db, event_type, obj)
    elif event_type == "charge.refunded":
        _handle_charge_refunded(db, obj)

    db.commit()

    if created_order is not None and settings.email_enabled:
        background_tasks.add_task(
            send_order_confirmation_email,
            settings,
            to_email=created_order.customer_email,
            order_id=str(created_order.id),
            customer_name=created_order.customer_name,
            currency=created_order.currency,
            amount_total_cents=created_order.amount_total_cents,
        )

    return {"received": True, "event_type": event_type}


def _handle_checkout_completed(db: Session, session_obj: dict[str, Any]) -> Order | None:
    checkout_id = session_obj.get("id")
    if checkout_id:
        existing = db.scalar(
            select(Order).where(Order.stripe_checkout_id == checkout_id)
        )
        if existing is not None:
            return None

    customer_details = session_obj.get("customer_details") or {}
    shipping_details = session_obj.get("shipping_details") or {}
    metadata = session_obj.get("metadata") or {}

    email = (
        customer_details.get("email")
        or session_obj.get("customer_email")
        or "unknown@example.com"
    ).strip().lower()

    user = None
    if metadata.get("user_id"):
        try:
            user = db.get(User, uuid.UUID(str(metadata["user_id"])))
        except ValueError:
            user = None
    if user is None:
        user = db.scalar(select(User).where(User.email == email))

    stripe_customer_id = session_obj.get("customer")
    if user is not None and stripe_customer_id and not user.stripe_customer_id:
        user.stripe_customer_id = str(stripe_customer_id)

    # Only create hardware orders for payment mode (or explicit sku)
    if session_obj.get("mode") == "subscription" and not metadata.get("sku"):
        return None

    tax_ids = customer_details.get("tax_ids") or []
    vat_id = tax_ids[0].get("value") if tax_ids and isinstance(tax_ids[0], dict) else None

    order = Order(
        user_id=user.id if user else None,
        stripe_checkout_id=checkout_id,
        stripe_invoice_id=session_obj.get("invoice"),
        customer_email=email,
        customer_name=customer_details.get("name") or shipping_details.get("name"),
        company_name=metadata.get("company_name"),
        company_vat_id=vat_id,
        shipping_address_json=shipping_details.get("address")
        or customer_details.get("address")
        or {},
        currency=str(session_obj.get("currency", "eur")).upper(),
        amount_total_cents=int(session_obj.get("amount_total", 0)),
        status="paid",
    )
    db.add(order)
    db.flush()

    sku = str(metadata.get("sku") or "LOUPE-V1-STD")
    quantity = int(metadata.get("quantity") or 1)
    for _ in range(max(1, quantity)):
        db.add(OrderItem(order_id=order.id, sku=sku, quantity=1))
    return order


def _handle_subscription_event(
    db: Session, event_type: str, sub_obj: dict[str, Any]
) -> None:
    customer_id = sub_obj.get("customer")
    if not customer_id:
        return

    user = db.scalar(select(User).where(User.stripe_customer_id == str(customer_id)))
    if user is None:
        return

    if event_type == "customer.subscription.deleted":
        user.subscription_tier = "free"
        user.subscription_status = "canceled"
        return

    sub_status = str(sub_obj.get("status", "active"))
    metadata = sub_obj.get("metadata") or {}
    tier = str(metadata.get("tier") or "cloud_pro")
    if tier not in ("free", "cloud_pro", "ai_only"):
        tier = "cloud_pro"

    user.subscription_status = sub_status
    user.subscription_tier = tier if sub_status in ("active", "trialing") else "free"


def _handle_charge_refunded(db: Session, charge_obj: dict[str, Any]) -> None:
    invoice_id = charge_obj.get("invoice")
    metadata = charge_obj.get("metadata") or {}
    order = None
    if invoice_id:
        order = db.scalar(select(Order).where(Order.stripe_invoice_id == str(invoice_id)))
    if order is None and metadata.get("order_id"):
        try:
            order = db.get(Order, uuid.UUID(str(metadata["order_id"])))
        except ValueError:
            order = None

    if order is not None:
        order.status = "refunded"
        open_rma = db.scalar(
            select(RMA).where(
                RMA.order_id == order.id,
                RMA.status.in_(("received", "inspected")),
            )
        )
        if open_rma is not None:
            open_rma.status = "refunded"
            refunds = (charge_obj.get("refunds") or {}).get("data") or []
            if refunds and isinstance(refunds[0], dict):
                open_rma.stripe_refund_id = refunds[0].get("id")
