# loupe-server

Open-source, self-hostable backend for **Loupe** — built with **FastAPI**, **PostgreSQL 16**, **Caddy 2**, and the [`loupe-core`](https://github.com/Loupe-care/loupe-core) background worker.

`loupe-server` powers both **Loupe Cloud** (`https://cloud.loupe.care`) and self-hosted deployments. Because [`loupe-app`](https://github.com/Loupe-care/loupe-app) supports Bitwarden-style custom Server URLs, any user can run this stack on their own hardware with zero third-party SaaS dependencies.

---

## Architecture & Services

Defined in `docker-compose.yml`:

| Service | Image / Source | Purpose |
| :--- | :--- | :--- |
| `caddy` | `caddy:2-alpine` | Reverse proxy with automatic HTTPS (`80`/`443`), `zstd`/`gzip` compression, and `256MB` max upload limit (`Caddyfile`) for multi-frame RAW10 `.loupe` archives. |
| `postgres` | `postgres:16-alpine` | Primary database initialized from `db/schema.sql`, also serving as the `SKIP LOCKED` job queue. |
| `api` | `ghcr.io/loupe/loupe-server` (`./api`) | FastAPI HTTP API server listening on port `8080`. |
| `worker` | `ghcr.io/loupe/loupe-worker` (`loupe-core`) | Background worker executing archive verification, linear reconstruction, and optional AI feedback jobs. |
| `minio` *(optional)* | `minio/minio:latest` | S3-compatible object storage enabled via `--profile minio`. |

---

## Quick Start (Self-Hosting with Docker Compose)

### 1. Local Disk Storage (Default — Zero S3 Setup)

```bash
cp .env.example .env
# Edit .env and set strong values for POSTGRES_PASSWORD and JWT_SECRET:
#   openssl rand -hex 32
docker compose up -d
```

For local testing, leave `LOUPE_DOMAIN=localhost`. For a public host, set `LOUPE_DOMAIN` to your domain and Caddy provisions TLS automatically.

### 2. S3 / MinIO Storage (Optional)

Set `STORAGE_DRIVER=s3`, `S3_ACCESS_KEY`, and `S3_SECRET_KEY` in `.env`, then launch with the `minio` profile:

```bash
STORAGE_DRIVER=s3 docker compose --profile minio up -d
```

You can also point `S3_ENDPOINT` and `S3_BUCKET` at an external S3-compatible service (AWS S3, Garage, Cloudflare R2).

---

## Configuration Reference

All settings are configured via environment variables (see `.env.example`):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LOUPE_DOMAIN` | `localhost` | Domain used by Caddy for automatic HTTPS. |
| `LOUPE_VERSION` | `latest` | Container image tag for `api` and `worker`. |
| `POSTGRES_DB` | `loupe` | PostgreSQL database name. |
| `POSTGRES_USER` | `loupe` | PostgreSQL user. |
| `POSTGRES_PASSWORD` | *(required)* | PostgreSQL password. |
| `JWT_SECRET` | *(required)* | Secret key for signing auth JWTs (generate with `openssl rand -hex 32`). |
| `STORAGE_DRIVER` | `local` | Capture storage driver: `local` or `s3`. |
| `LOCAL_STORAGE_DIR` | `/data/captures` | Filesystem path inside containers when `STORAGE_DRIVER=local`. |
| `S3_ENDPOINT` | `http://minio:9000` | S3-compatible endpoint URL when `STORAGE_DRIVER=s3`. |
| `S3_BUCKET` | `loupe-captures` | S3 bucket name for `.loupe` archives and derived artifacts. |
| `S3_ACCESS_KEY` | *(empty)* | S3 / MinIO access key. |
| `S3_SECRET_KEY` | *(empty)* | S3 / MinIO secret key. |
| `FACTORY_CA_PUBKEY_B64` | *(empty)* | Optional base64 override for the Loupe Factory Root CA Ed25519 public key. |
| `FACTORY_CA_PUBKEY_PEM` | *(empty)* | Optional PEM override for the Loupe Factory Root CA Ed25519 public key. |
| `ENABLE_OPS_MODULE` | `false` | Enables optional commerce/ops routes (Stripe billing, `/api/v1/admin/*`, `/admin`). Leave `false` for self-hosting. |
| `AI_BASE_URL` | *(empty)* | Optional OpenAI-compatible AI Feedback endpoint (e.g., `https://ai.loupe.care/v1` or local Ollama/vLLM). Leave blank for 100% offline operation. |
| `AI_API_KEY` | *(empty)* | Optional Bearer key for `AI_BASE_URL`. |
| `SMTP_HOST` | *(empty)* | Optional SMTP server hostname for transactional email. |
| `SMTP_PORT` | `587` | SMTP port. |
| `SMTP_USER` / `SMTP_PASS` | *(empty)* | Optional SMTP credentials. |
| `SMTP_FROM` | `noreply@localhost` | Sender address for transactional emails. |

---

## Hardware-Rooted Provenance

The Loupe Factory Root CA **Ed25519 public key** is built into `loupe-server` by default, so genuine Loupe devices and signed `.loupe` capture archives verify offline with zero extra configuration. Only set `FACTORY_CA_PUBKEY_B64` or `FACTORY_CA_PUBKEY_PEM` when running development hardware or custom-provisioned units.

---

## API Surface

FastAPI automatically exposes interactive OpenAPI docs at `/docs` when running.

### Core Open-Source Endpoints

| Group | Method | Path | Description |
| :--- | :--- | :--- | :--- |
| System | `GET` | `/healthz` | Health check endpoint. |
| System | `GET` | `/api/v1/capabilities` | Server capabilities discovered by clients. |
| Auth | `POST` | `/api/v1/auth/register` | Create a new user account. |
| Auth | `POST` | `/api/v1/auth/login` | Authenticate and obtain JWT access/refresh tokens. |
| Auth | `POST` | `/api/v1/auth/refresh` | Refresh an access token pair. |
| Auth | `GET` | `/api/v1/auth/me` | Return the authenticated user profile. |
| Devices | `POST` | `/api/v1/devices/challenge` | Issue a live challenge for device ownership proof. |
| Devices | `POST` | `/api/v1/devices/claim` | Verify device certificate + challenge signature and bind to account. |
| Devices | `GET` | `/api/v1/devices` | List devices linked to the current account. |
| Devices | `POST` | `/api/v1/devices/{device_id}/unlink` | Unlink a device (supports ownership transfer). |
| Captures | `POST` | `/api/v1/body-sites` | Create a body site for longitudinal tracking. |
| Captures | `GET` | `/api/v1/body-sites` | List user body sites. |
| Captures | `POST` | `/api/v1/captures` | Upload a `.loupe` capture archive and enqueue processing. |
| Captures | `GET` | `/api/v1/captures` | List uploaded captures. |
| Captures | `GET` | `/api/v1/captures/{capture_id}/results` | Retrieve reconstructed metrics, previews, and job status. |

### Optional Ops & Commerce Module (`ENABLE_OPS_MODULE=true`)

Disabled by default for self-hosted deployments. When enabled, mounts:

- Billing: `POST /api/v1/billing/checkout`, `POST /api/v1/billing/portal`, `POST /api/v1/stripe/webhook`
- Admin API (`/api/v1/admin`): `orders`, `orders/export-csv`, `orders/{order_id}/pack`, `orders/{order_id}/ship`, `rmas`, `rmas/{rma_id}/transition`, `customer-lookup`
- Admin UI: `GET /admin`

---

## Local Development & Testing

Requirements: Python **3.11+**.

```bash
cd api
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

Run the API with hot reload:

```bash
.venv/bin/uvicorn loupe_api.main:app --host 0.0.0.0 --port 8080 --reload
```

To enable the optional ops/commerce routes locally:

```bash
ENABLE_OPS_MODULE=true .venv/bin/uvicorn loupe_api.main:app --port 8080
```

---

## Repository Layout

```text
loupe-server/
├── .env.example              # Environment configuration template
├── Caddyfile                 # Reverse proxy, compression, 256MB upload limit
├── docker-compose.yml        # Full self-hosted stack (Caddy, Postgres, API, Worker, optional MinIO)
├── db/
│   └── schema.sql            # PostgreSQL schema (core + optional ops tables)
└── api/
    ├── Dockerfile            # API container image
    ├── pyproject.toml        # Python dependencies & pytest config
    ├── loupe_api/
    │   ├── main.py           # FastAPI app factory
    │   ├── config.py         # Settings management
    │   ├── crypto.py         # Factory CA & device signature verification
    │   ├── db.py             # SQLAlchemy engine & session setup
    │   ├── schemas.py        # Pydantic request/response schemas
    │   ├── security.py       # Argon2 password hashing & JWT auth
    │   ├── storage.py        # Local disk & S3 storage backends
    │   └── routers/          # Core routers + feature-flagged ops/ routers
    └── tests/                # API test suite
```

---

## Related Repositories

| Repository | Description |
| :--- | :--- |
| [`Loupe-care/loupe-core`](https://github.com/Loupe-care/loupe-core) | Open-source linear 4×4 RGB-IR imaging pipeline & worker |
| [`Loupe-care/loupe-app`](https://github.com/Loupe-care/loupe-app) | Cross-platform Desktop + Mobile client (Tauri v2 + `loupe-client-core`) |
| [loupe.care](https://loupe.care) | Product overview, documentation, and downloads |
