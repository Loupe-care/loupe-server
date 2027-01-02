from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from loupe_api.crypto import DEFAULT_FACTORY_CA_PUBKEY_B64

INSECURE_DEFAULT_JWT_SECRET = "dev-insecure-jwt-secret-change-in-production-32bytes"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    server_version: str = "1.0.0"
    loupe_core_version: str = "1.0.0"
    loupe_env: str = Field(default="development", alias="LOUPE_ENV")

    # Database
    database_url: str = Field(
        default="sqlite:///./loupe_dev.db",
        alias="DATABASE_URL",
    )

    # Auth / JWT
    jwt_secret: str = Field(
        default=INSECURE_DEFAULT_JWT_SECRET,
        alias="JWT_SECRET",
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 30
    registration_open: bool = Field(default=True, alias="REGISTRATION_OPEN")

    # Upload / Rate-limiting guards
    max_upload_bytes: int = Field(
        default=128 * 1024 * 1024, alias="MAX_UPLOAD_BYTES"
    )
    rate_limit_enabled: bool = Field(default=True, alias="RATE_LIMIT_ENABLED")
    rate_limit_window_seconds: int = Field(
        default=60, alias="RATE_LIMIT_WINDOW_SECONDS"
    )
    rate_limit_auth_max: int = Field(default=10, alias="RATE_LIMIT_AUTH_MAX")
    rate_limit_ai_max: int = Field(default=20, alias="RATE_LIMIT_AI_MAX")

    # Hardware Identity — Loupe Factory Root CA (Ed25519 public key).
    # Defaults to the built-in public key so self-hosted servers verify genuine
    # Loupes offline with zero extra configuration; set env vars only to override.
    factory_ca_pubkey_b64: str = Field(
        default=DEFAULT_FACTORY_CA_PUBKEY_B64, alias="FACTORY_CA_PUBKEY_B64"
    )
    factory_ca_pubkey_pem: str = Field(default="", alias="FACTORY_CA_PUBKEY_PEM")
    challenge_ttl_seconds: int = 300

    # Object Storage
    storage_driver: Literal["local", "s3"] = Field(
        default="local", alias="STORAGE_DRIVER"
    )
    local_storage_dir: str = Field(
        default="./data/captures", alias="LOCAL_STORAGE_DIR"
    )
    s3_endpoint: str = Field(default="http://minio:9000", alias="S3_ENDPOINT")
    s3_bucket: str = Field(default="loupe-captures", alias="S3_BUCKET")
    s3_access_key: str = Field(default="", alias="S3_ACCESS_KEY")
    s3_secret_key: str = Field(default="", alias="S3_SECRET_KEY")
    s3_region: str = Field(default="us-east-1", alias="S3_REGION")

    # Optional AI Feedback Gateway
    ai_base_url: str = Field(default="", alias="AI_BASE_URL")
    ai_api_key: str = Field(default="", alias="AI_API_KEY")

    # Optional SMTP / Postal HTTP API transactional email
    postal_api_url: str = Field(default="", alias="POSTAL_API_URL")
    postal_api_key: str = Field(default="", alias="POSTAL_API_KEY")
    smtp_host: str = Field(default="", alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_user: str = Field(default="", alias="SMTP_USER")
    smtp_pass: str = Field(default="", alias="SMTP_PASS")
    smtp_from: str = Field(default="noreply@localhost", alias="SMTP_FROM")
    smtp_use_tls: bool = Field(default=True, alias="SMTP_USE_TLS")

    # Password reset
    password_reset_expire_minutes: int = Field(
        default=30, alias="PASSWORD_RESET_EXPIRE_MINUTES"
    )

    # Optional AI Feedback Gateway (OpenAI-compatible)
    ai_model: str = Field(default="gpt-4o-mini", alias="AI_MODEL")
    ai_timeout_seconds: float = Field(default=30.0, alias="AI_TIMEOUT_SECONDS")

    app_base_url: str = Field(default="http://localhost:8080", alias="APP_BASE_URL")
    webauthn_rp_id: str = Field(default="", alias="WEBAUTHN_RP_ID")
    webauthn_rp_name: str = Field(default="Loupe", alias="WEBAUTHN_RP_NAME")
    webauthn_origin: str = Field(default="", alias="WEBAUTHN_ORIGIN")
    cors_origins: str = Field(
        default=(
            "https://loupe.care,"
            "https://www.loupe.care,"
            "https://cloud.loupe.care,"
            "tauri://localhost,"
            "http://tauri.localhost,"
            "https://tauri.localhost,"
            "http://localhost:5173,"
            "http://127.0.0.1:5173,"
            "http://localhost:1420,"
            "http://127.0.0.1:1420"
        ),
        alias="CORS_ORIGINS",
    )

    @model_validator(mode="after")
    def _validate_production_secrets(self) -> "Settings":
        if self.loupe_env.strip().lower() in {"production", "prod"}:
            secret = self.jwt_secret.strip()
            if not secret or secret == INSECURE_DEFAULT_JWT_SECRET or len(secret) < 32:
                raise ValueError(
                    "JWT_SECRET must be set to a strong secret (>= 32 characters) "
                    "and must not use the default value when LOUPE_ENV=production"
                )
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["https://loupe.care", "https://cloud.loupe.care"]

    @property
    def ai_feedback_enabled(self) -> bool:
        return bool(self.ai_base_url.strip())

    @property
    def email_enabled(self) -> bool:
        return bool(
            (self.postal_api_url.strip() and self.postal_api_key.strip())
            or self.smtp_host.strip()
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
