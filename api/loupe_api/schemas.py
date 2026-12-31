from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


# ============================================================================
# System / Capabilities
# ============================================================================


class HealthResponse(BaseModel):
    status: str = "ok"
    db: str = "ok"


class CapabilitiesResponse(BaseModel):
    server_version: str
    loupe_core_version: str
    storage_mode: Literal["local", "s3"]
    ai_feedback_enabled: bool
    registration_open: bool
    ops_enabled: bool = False


# ============================================================================
# Auth
# ============================================================================


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    display_name: str | None = Field(default=None, max_length=120)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    totp_code: str | None = Field(default=None, max_length=32)


class RefreshRequest(BaseModel):
    refresh_token: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str | None
    role: str
    subscription_tier: str
    subscription_status: str
    created_at: datetime


class AuthResponse(BaseModel):
    user: UserResponse
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=1)
    new_password: str = Field(min_length=8, max_length=128)


class StatusMessageResponse(BaseModel):
    status: str = "ok"
    detail: str


class DeleteAccountRequest(BaseModel):
    password: str | None = Field(default=None, max_length=128)


class TotpSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str


class TotpConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class TotpConfirmResponse(BaseModel):
    status: str = "ok"
    totp_enabled: bool = True
    backup_codes: list[str]


class TotpDisableRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    code: str | None = Field(default=None, max_length=32)


class PasskeySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    created_at: datetime
    last_used_at: datetime | None


class MfaStatusResponse(BaseModel):
    totp_enabled: bool
    backup_codes_remaining: int
    passkeys: list[PasskeySummary]


class PasskeyOptionsResponse(BaseModel):
    challenge_id: uuid.UUID
    options: dict[str, Any]


class PasskeyRegisterVerifyRequest(BaseModel):
    challenge_id: uuid.UUID
    credential: dict[str, Any]
    label: str | None = Field(default=None, max_length=80)


class PasskeyLoginOptionsRequest(BaseModel):
    email: EmailStr | None = None


class PasskeyLoginVerifyRequest(BaseModel):
    challenge_id: uuid.UUID
    credential: dict[str, Any]


# ============================================================================
# Stateless AI Feedback Gateway
# ============================================================================


class AiFeedbackRequest(BaseModel):
    body_site_label: str | None = Field(default=None, max_length=120)
    metrics: dict[str, Any] = Field(default_factory=dict)
    longitudinal_deltas: dict[str, Any] | None = None
    user_question: str | None = Field(default=None, max_length=1000)


class AiFeedbackResponse(BaseModel):
    model: str
    summary: str
    disclaimer: str
    stateless: bool = True


# ============================================================================
# Devices
# ============================================================================


class ChallengeRequest(BaseModel):
    purpose: Literal["claim", "session", "unlink"] = "claim"


class ChallengeResponse(BaseModel):
    challenge_id: uuid.UUID
    nonce_b64: str
    purpose: str
    expires_at: datetime


class DeviceClaimRequest(BaseModel):
    challenge_id: uuid.UUID
    device_cert: dict[str, Any]
    counter: int = Field(ge=1)
    sig_b64: str
    nickname: str | None = Field(default=None, max_length=120)
    firmware_version: str | None = Field(default=None, max_length=64)


class DeviceUnlinkRequest(BaseModel):
    password: str


class DeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    serial_number: str
    hw_rev: str
    lcal_version: int
    lcal_sha256: str
    last_counter: int
    firmware_version: str | None
    nickname: str | None
    owner_user_id: uuid.UUID | None
    claimed_at: datetime | None
    lifecycle_status: str
    qc_passed: bool
    created_at: datetime


# ============================================================================
# Captures & Analysis Results
# ============================================================================


class BodySiteCreateRequest(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    notes: str | None = None


class BodySiteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    notes: str | None
    created_at: datetime


class CaptureResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    device_id: uuid.UUID
    body_site_id: uuid.UUID | None
    capture_counter: int
    captured_at_utc: datetime
    archive_storage_key: str
    archive_size_bytes: int
    archive_sha256: str
    signature_verified: bool
    telemetry_json: dict[str, Any]
    created_at: datetime


class CaptureUploadResponse(BaseModel):
    capture: CaptureResponse
    job_id: int
    analysis_result_id: uuid.UUID


class AnalysisResultResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    capture_id: uuid.UUID
    pipeline_kind: str
    pipeline_version: str
    status: str
    metrics_json: dict[str, Any]
    artifacts_json: dict[str, Any]
    ai_feedback_md: str | None
    error_message: str | None
    created_at: datetime
    completed_at: datetime | None


class CaptureResultsResponse(BaseModel):
    capture: CaptureResponse
    results: list[AnalysisResultResponse]


# ============================================================================
# Ops & Commerce (ENABLE_OPS_MODULE=true)
# ============================================================================


class FactoryRegisterRequest(BaseModel):
    device_cert: dict[str, Any]
    batch_id: str | None = None
    qc_passed: bool = True
    firmware_version: str | None = None
    lcal_storage_key: str | None = None


class OrderItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sku: str
    quantity: int
    device_id: uuid.UUID | None


class OrderResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None
    stripe_checkout_id: str | None
    stripe_invoice_id: str | None
    customer_email: str
    customer_name: str | None
    company_name: str | None
    company_vat_id: str | None
    shipping_address_json: dict[str, Any]
    currency: str
    amount_total_cents: int
    status: str
    carrier: str | None
    tracking_number: str | None
    shipped_at: datetime | None
    created_at: datetime
    items: list[OrderItemResponse] = []


class PackOrderRequest(BaseModel):
    serial_number: str
    order_item_id: uuid.UUID | None = None


class ShipOrderRequest(BaseModel):
    carrier: str = Field(min_length=1, max_length=64)
    tracking_number: str = Field(min_length=1, max_length=128)


class RMACreateRequest(BaseModel):
    user_id: uuid.UUID
    device_serial: str
    order_id: uuid.UUID | None = None
    reason: str = Field(min_length=3, max_length=500)


class RMATransitionRequest(BaseModel):
    target_status: Literal[
        "approved",
        "label_sent",
        "received",
        "inspected",
        "refunded",
        "replaced",
        "rejected",
    ]
    return_tracking_number: str | None = None
    inspection_notes: str | None = None
    stripe_refund_id: str | None = None
    refurbishable: bool = False
    replacement_serial: str | None = None


class RMAResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    order_id: uuid.UUID | None
    device_id: uuid.UUID
    replacement_device_id: uuid.UUID | None
    reason: str
    status: str
    return_tracking_number: str | None
    stripe_refund_id: str | None
    inspection_notes: str | None
    created_at: datetime
    updated_at: datetime


class CustomerLookupResponse(BaseModel):
    user: UserResponse | None
    devices: list[DeviceResponse]
    orders: list[OrderResponse]
    rmas: list[RMAResponse]


class CheckoutSessionRequest(BaseModel):
    kind: Literal["hardware", "subscription", "ai_only"] = "hardware"
    currency: Literal["EUR", "USD"] = "EUR"
    quantity: int = Field(default=1, ge=1, le=50)
    success_url: str | None = None
    cancel_url: str | None = None


class PortalSessionRequest(BaseModel):
    return_url: str | None = None
