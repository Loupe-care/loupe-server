from __future__ import annotations

import csv
import io
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from loupe_api.config import Settings
from loupe_api.crypto import (
    CryptoVerificationError,
    load_factory_ca_public_key,
    verify_device_certificate,
)
from loupe_api.db import Device, Order, OrderItem, RMA, User, utcnow
from loupe_api.mailer import send_order_shipped_email
from loupe_api.schemas import (
    CustomerLookupResponse,
    DeviceResponse,
    FactoryRegisterRequest,
    OrderResponse,
    PackOrderRequest,
    RMACreateRequest,
    RMAResponse,
    RMATransitionRequest,
    ShipOrderRequest,
    UserResponse,
)
from loupe_api.security import get_app_settings, get_db, require_roles

router = APIRouter(prefix="/api/v1/admin", tags=["admin-ops"])

RMA_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "requested": {"approved", "rejected"},
    "approved": {"label_sent", "rejected"},
    "label_sent": {"received"},
    "received": {"inspected"},
    "inspected": {"refunded", "replaced", "rejected"},
    "refunded": set(),
    "replaced": set(),
    "rejected": set(),
}


def _get_factory_ca_pubkey(request: Request, settings: Settings):
    cached = getattr(request.app.state, "factory_ca_pubkey", None)
    if cached is not None:
        return cached
    try:
        return load_factory_ca_public_key(
            pubkey_b64=settings.factory_ca_pubkey_b64,
            pubkey_pem=settings.factory_ca_pubkey_pem,
        )
    except CryptoVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


# ============================================================================
# Factory Provisioning Registration
# ============================================================================


@router.post(
    "/factory/register",
    response_model=DeviceResponse,
    status_code=status.HTTP_201_CREATED,
)
def factory_register_device(
    body: FactoryRegisterRequest,
    request: Request,
    _actor: User = Depends(require_roles("admin", "factory")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> DeviceResponse:
    ca_pubkey = _get_factory_ca_pubkey(request, settings)
    try:
        verify_device_certificate(body.device_cert, ca_pubkey)
    except CryptoVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Device certificate verification failed: {exc}",
        ) from exc

    serial = str(body.device_cert["serial"])
    existing = db.scalar(select(Device).where(Device.serial_number == serial))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device {serial} is already registered",
        )

    device = Device(
        serial_number=serial,
        hw_rev=str(body.device_cert["hw_rev"]),
        mcu_uid_sha256=str(body.device_cert["mcu_uid_sha256"]),
        pubkey_b64=str(body.device_cert["pubkey_b64"]),
        device_cert_json=body.device_cert,
        lcal_version=int(body.device_cert.get("lcal_version", 1)),
        lcal_sha256=str(body.device_cert["lcal_sha256"]),
        lcal_storage_key=body.lcal_storage_key,
        firmware_version=body.firmware_version,
        batch_id=body.batch_id,
        qc_passed=body.qc_passed,
        lifecycle_status="in_stock" if body.qc_passed else "in_factory",
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    return DeviceResponse.model_validate(device)


# ============================================================================
# Orders & Fulfillment
# ============================================================================


@router.get("/orders", response_model=list[OrderResponse])
def list_orders(
    status_filter: str | None = Query(default=None, alias="status"),
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> list[OrderResponse]:
    stmt = (
        select(Order)
        .options(selectinload(Order.items))
        .order_by(Order.created_at.desc())
    )
    if status_filter:
        stmt = stmt.where(Order.status == status_filter)
    orders = db.scalars(stmt).all()
    return [OrderResponse.model_validate(o) for o in orders]


@router.get("/orders/export-csv", response_class=PlainTextResponse)
def export_shipping_csv(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    orders = db.scalars(
        select(Order)
        .where(Order.status.in_(("paid", "packed")))
        .order_by(Order.created_at.asc())
    ).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "order_id",
            "status",
            "customer_name",
            "customer_email",
            "line1",
            "city",
            "postal_code",
            "country",
        ]
    )
    for o in orders:
        addr = o.shipping_address_json or {}
        writer.writerow(
            [
                str(o.id),
                o.status,
                o.customer_name or "",
                o.customer_email,
                addr.get("line1", ""),
                addr.get("city", ""),
                addr.get("postal_code", ""),
                addr.get("country", ""),
            ]
        )
    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="shipping_orders.csv"'},
    )


@router.post("/orders/{order_id}/pack", response_model=OrderResponse)
def pack_order_scan_device(
    order_id: uuid.UUID,
    body: PackOrderRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> OrderResponse:
    order = db.scalar(
        select(Order).options(selectinload(Order.items)).where(Order.id == order_id)
    )
    if order is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Order not found"
        )
    if order.status not in ("paid", "packed"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot pack order in status '{order.status}'",
        )

    device = db.scalar(
        select(Device).where(Device.serial_number == body.serial_number)
    )
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {body.serial_number} not found",
        )
    if device.lifecycle_status != "in_stock":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Device {body.serial_number} must be 'in_stock' "
                f"(currently '{device.lifecycle_status}')"
            ),
        )

    target_item: OrderItem | None = None
    if body.order_item_id is not None:
        for item in order.items:
            if item.id == body.order_item_id:
                target_item = item
                break
        if target_item is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Order item not found"
            )
        if target_item.device_id is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Order item already has an allocated device",
            )
    else:
        for item in order.items:
            if item.device_id is None:
                target_item = item
                break
        if target_item is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="All order items already have allocated devices",
            )

    target_item.device_id = device.id
    device.lifecycle_status = "allocated"

    if all(item.device_id is not None for item in order.items):
        order.status = "packed"

    db.commit()
    db.refresh(order)
    return OrderResponse.model_validate(order)


@router.post("/orders/{order_id}/ship", response_model=OrderResponse)
def ship_order(
    order_id: uuid.UUID,
    body: ShipOrderRequest,
    background_tasks: BackgroundTasks,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> OrderResponse:
    order = db.scalar(
        select(Order).options(selectinload(Order.items)).where(Order.id == order_id)
    )
    if order is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Order not found"
        )
    if order.status != "packed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Order must be 'packed' before shipping (currently '{order.status}')",
        )

    order.carrier = body.carrier
    order.tracking_number = body.tracking_number
    order.shipped_at = utcnow()
    order.status = "shipped"

    for item in order.items:
        if item.device_id is not None:
            dev = db.get(Device, item.device_id)
            if dev is not None and dev.lifecycle_status == "allocated":
                dev.lifecycle_status = "shipped"

    db.commit()
    db.refresh(order)

    if settings.email_enabled:
        background_tasks.add_task(
            send_order_shipped_email,
            settings,
            to_email=order.customer_email,
            order_id=str(order.id),
            carrier=body.carrier,
            tracking_number=body.tracking_number,
            customer_name=order.customer_name,
        )

    return OrderResponse.model_validate(order)


# ============================================================================
# Returns & RMA State Machine
# ============================================================================


@router.get("/rmas", response_model=list[RMAResponse])
def list_rmas(
    status_filter: str | None = Query(default=None, alias="status"),
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> list[RMAResponse]:
    stmt = select(RMA).order_by(RMA.created_at.desc())
    if status_filter:
        stmt = stmt.where(RMA.status == status_filter)
    return [RMAResponse.model_validate(r) for r in db.scalars(stmt).all()]


@router.post("/rmas", response_model=RMAResponse, status_code=status.HTTP_201_CREATED)
def create_rma(
    body: RMACreateRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> RMAResponse:
    user = db.get(User, body.user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )
    device = db.scalar(
        select(Device).where(Device.serial_number == body.device_serial)
    )
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Device not found"
        )

    rma = RMA(
        user_id=user.id,
        order_id=body.order_id,
        device_id=device.id,
        reason=body.reason,
        status="requested",
    )
    device.lifecycle_status = "rma"
    db.add(rma)
    db.commit()
    db.refresh(rma)
    return RMAResponse.model_validate(rma)


@router.post("/rmas/{rma_id}/transition", response_model=RMAResponse)
def transition_rma(
    rma_id: uuid.UUID,
    body: RMATransitionRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> RMAResponse:
    rma = db.get(RMA, rma_id)
    if rma is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="RMA not found"
        )

    allowed = RMA_ALLOWED_TRANSITIONS.get(rma.status, set())
    if body.target_status not in allowed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Invalid RMA transition from '{rma.status}' to '{body.target_status}'",
        )

    device = db.get(Device, rma.device_id)
    if body.return_tracking_number is not None:
        rma.return_tracking_number = body.return_tracking_number
    if body.inspection_notes is not None:
        rma.inspection_notes = body.inspection_notes

    if body.target_status == "refunded":
        rma.stripe_refund_id = body.stripe_refund_id
        if device is not None:
            device.owner_user_id = None
            device.claimed_at = None
            device.lifecycle_status = "in_stock" if body.refurbishable else "retired"
        if rma.order_id is not None:
            order = db.get(Order, rma.order_id)
            if order is not None:
                order.status = "refunded"
    elif body.target_status == "replaced":
        if not body.replacement_serial:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="replacement_serial is required when transitioning to 'replaced'",
            )
        replacement = db.scalar(
            select(Device).where(Device.serial_number == body.replacement_serial)
        )
        if replacement is None or replacement.lifecycle_status != "in_stock":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Replacement device must exist and be 'in_stock'",
            )
        rma.replacement_device_id = replacement.id
        replacement.lifecycle_status = "shipped"
        if device is not None:
            device.owner_user_id = None
            device.claimed_at = None
            device.lifecycle_status = "retired"

    rma.status = body.target_status
    db.commit()
    db.refresh(rma)
    return RMAResponse.model_validate(rma)


# ============================================================================
# Customer Support Lookup
# ============================================================================


@router.get("/customer-lookup", response_model=CustomerLookupResponse)
def customer_lookup(
    email: str = Query(..., min_length=3),
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> CustomerLookupResponse:
    normalized = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized))

    devices: list[Device] = []
    rmas: list[RMA] = []
    if user is not None:
        devices = list(
            db.scalars(select(Device).where(Device.owner_user_id == user.id)).all()
        )
        rmas = list(
            db.scalars(
                select(RMA)
                .where(RMA.user_id == user.id)
                .order_by(RMA.created_at.desc())
            ).all()
        )

    orders = list(
        db.scalars(
            select(Order)
            .options(selectinload(Order.items))
            .where(Order.customer_email == normalized)
            .order_by(Order.created_at.desc())
        ).all()
    )

    return CustomerLookupResponse(
        user=UserResponse.model_validate(user) if user else None,
        devices=[DeviceResponse.model_validate(d) for d in devices],
        orders=[OrderResponse.model_validate(o) for o in orders],
        rmas=[RMAResponse.model_validate(r) for r in rmas],
    )
