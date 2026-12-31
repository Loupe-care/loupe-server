-- Loupe — PostgreSQL Schema (v1)
-- Part 1: Open-Source `loupe-server` Core (runs on both Loupe Cloud & Self-Hosted)
-- Part 2: Loupe Platform Ops & Commerce (enabled only on Loupe Cloud)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- PART 1: OPEN-SOURCE LOUPE SERVER CORE
-- ============================================================================

CREATE TABLE users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email               TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    display_name        TEXT,
    role                TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin', 'factory')),
    -- Billing / AI entitlements (unused in self-hosted mode unless AI-only key is set)
    stripe_customer_id  TEXT UNIQUE,
    subscription_tier   TEXT NOT NULL DEFAULT 'free' CHECK (subscription_tier IN ('free', 'cloud_pro', 'ai_only')),
    subscription_status TEXT NOT NULL DEFAULT 'none',
    totp_secret         TEXT,
    totp_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    totp_backup_codes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Optional WebAuthn / Passkey credentials per user
CREATE TABLE user_passkeys (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id       TEXT NOT NULL UNIQUE,
    public_key_b64      TEXT NOT NULL,
    sign_count          BIGINT NOT NULL DEFAULT 0,
    label               TEXT NOT NULL DEFAULT 'Passkey',
    transports_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at        TIMESTAMPTZ
);

CREATE INDEX idx_user_passkeys_user ON user_passkeys(user_id);

CREATE TABLE webauthn_challenges (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID REFERENCES users(id) ON DELETE CASCADE,
    challenge_b64       TEXT NOT NULL UNIQUE,
    purpose             TEXT NOT NULL CHECK (purpose IN ('register', 'authenticate')),
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ
);

-- One user can own multiple physical Loupes (1:N).
-- In self-hosted mode, devices are registered when claimed via Factory CA cert verification.
CREATE TABLE devices (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    serial_number       TEXT NOT NULL UNIQUE,          -- e.g. LOUPE-D2-000142
    hw_rev              TEXT NOT NULL,                 -- e.g. Loupe-Main-RevD.2
    mcu_uid_sha256      TEXT NOT NULL UNIQUE,          -- SHA-256 of 96-bit STM32N657 UID
    pubkey_b64          TEXT NOT NULL UNIQUE,          -- ECDSA P-256 public key
    device_cert_json    JSONB NOT NULL,                -- Factory CA signed certificate
    lcal_version        INT NOT NULL DEFAULT 1,
    lcal_sha256         TEXT NOT NULL,                 -- Bound to STM32N657 OTP & LCAL v1 blob
    lcal_storage_key    TEXT,                          -- S3/local path to LCAL v1 binary
    last_counter        BIGINT NOT NULL DEFAULT 0,     -- Monotonic anti-replay counter
    firmware_version    TEXT,
    nickname            TEXT,                          -- User-assigned label (e.g. "Clinic Room 2")
    owner_user_id       UUID REFERENCES users(id) ON DELETE SET NULL,
    claimed_at          TIMESTAMPTZ,
    lifecycle_status    TEXT NOT NULL DEFAULT 'active' CHECK (
        lifecycle_status IN ('in_factory', 'in_stock', 'allocated', 'shipped', 'active', 'rma', 'retired')
    ),
    batch_id            TEXT,
    qc_passed           BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_devices_owner ON devices(owner_user_id);
CREATE INDEX idx_devices_status ON devices(lifecycle_status);

-- Short-lived nonces for live hardware challenge-response authentication
CREATE TABLE device_challenges (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID REFERENCES users(id) ON DELETE CASCADE,
    nonce_b64           TEXT NOT NULL UNIQUE,
    purpose             TEXT NOT NULL CHECK (purpose IN ('claim', 'session', 'unlink')),
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ
);

-- Longitudinal tracking zones (e.g., "Left Cheek", "Forehead", "Spot #3")
CREATE TABLE body_sites (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label               TEXT NOT NULL,
    notes               TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Individual signed .loupe capture archives
CREATE TABLE captures (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id           UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    body_site_id        UUID REFERENCES body_sites(id) ON DELETE SET NULL,
    capture_counter     BIGINT NOT NULL,
    captured_at_utc     TIMESTAMPTZ NOT NULL,
    archive_storage_key TEXT NOT NULL,                 -- S3/local path to .loupe archive
    archive_size_bytes  BIGINT NOT NULL,
    archive_sha256      TEXT NOT NULL,
    signature_verified  BOOLEAN NOT NULL DEFAULT FALSE,-- Verified offline against device_cert + Factory CA
    telemetry_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, capture_counter)
);

CREATE INDEX idx_captures_user_time ON captures(user_id, captured_at_utc DESC);
CREATE INDEX idx_captures_site ON captures(body_site_id, captured_at_utc DESC);

-- Outputs of the open-source `loupe-core` pipeline & optional AI Feedback Gateway
CREATE TABLE analysis_results (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    capture_id          UUID NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    pipeline_kind       TEXT NOT NULL CHECK (pipeline_kind IN ('loupe_core_local', 'loupe_core_server', 'ai_feedback')),
    pipeline_version    TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    metrics_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
    artifacts_json      JSONB NOT NULL DEFAULT '{}'::jsonb, -- storage keys for fused RGB, melanin, hemoglobin, normal map, etc.
    ai_feedback_md      TEXT,                               -- Optional specialized LLM feedback
    error_message       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at        TIMESTAMPTZ
);

CREATE INDEX idx_analysis_capture ON analysis_results(capture_id);

-- Lightweight Postgres-backed job queue (eliminates Redis/RabbitMQ)
CREATE TABLE jobs (
    id                  BIGSERIAL PRIMARY KEY,
    job_type            TEXT NOT NULL,                 -- e.g. 'process_capture', 'ai_feedback', 'send_email'
    payload_json        JSONB NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    attempts            INT NOT NULL DEFAULT 0,
    max_attempts        INT NOT NULL DEFAULT 3,
    run_after           TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at           TIMESTAMPTZ,
    locked_by           TEXT,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_jobs_poll ON jobs(status, run_after) WHERE status = 'queued';

-- ============================================================================
-- PART 2: LOUPE PLATFORM OPS & COMMERCE (Proprietary Cloud Only)
-- ============================================================================

CREATE TABLE orders (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID REFERENCES users(id) ON DELETE SET NULL,
    stripe_checkout_id      TEXT UNIQUE,
    stripe_invoice_id       TEXT UNIQUE,
    customer_email          TEXT NOT NULL,
    customer_name           TEXT,
    company_name            TEXT,
    company_vat_id          TEXT,
    shipping_address_json   JSONB NOT NULL,
    currency                TEXT NOT NULL DEFAULT 'EUR',
    amount_total_cents      INT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'paid' CHECK (
        status IN ('pending', 'paid', 'packed', 'shipped', 'delivered', 'refunded', 'cancelled')
    ),
    carrier                 TEXT,
    tracking_number         TEXT,
    shipped_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE order_items (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    order_id                UUID NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    sku                     TEXT NOT NULL,             -- e.g. 'LOUPE-V1-STD'
    quantity                INT NOT NULL DEFAULT 1,
    device_id               UUID REFERENCES devices(id) ON DELETE SET NULL -- Scanned at packing
);

CREATE TABLE rmas (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    order_id                UUID REFERENCES orders(id) ON DELETE SET NULL,
    device_id               UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    replacement_device_id   UUID REFERENCES devices(id) ON DELETE SET NULL,
    reason                  TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'requested' CHECK (
        status IN ('requested', 'approved', 'label_sent', 'received', 'inspected', 'refunded', 'replaced', 'rejected')
    ),
    return_tracking_number  TEXT,
    stripe_refund_id        TEXT,
    inspection_notes        TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
