# Loupe Server (`loupe-server`)

Open-source FastAPI backend for Loupe (runs identically on Loupe Cloud and self-hosted deployments).

## Local Development & Testing

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

Run server locally:

```bash
.venv/bin/uvicorn loupe_api.main:app --host 0.0.0.0 --port 8080 --reload
```

Enable Loupe Platform Ops & Commerce module:

```bash
ENABLE_OPS_MODULE=true .venv/bin/uvicorn loupe_api.main:app --port 8080
```
