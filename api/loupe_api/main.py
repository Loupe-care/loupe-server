from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.engine import Engine

from loupe_api.config import Settings, get_settings
from loupe_api.db import Base, build_engine, build_session_factory, ensure_schema_migrations
from loupe_api.routers import ai, auth, captures, devices, system
from loupe_api.storage import StorageBackend, build_storage_backend


def create_app(
    *,
    settings: Settings | None = None,
    engine: Engine | None = None,
    storage: StorageBackend | None = None,
    factory_ca_pubkey: Any | None = None,
    create_tables: bool = True,
) -> FastAPI:
    cfg = settings or get_settings()
    db_engine = engine or build_engine(cfg.database_url)
    session_factory = build_session_factory(db_engine)
    storage_backend = storage or build_storage_backend(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if create_tables:
            Base.metadata.create_all(bind=db_engine)
            ensure_schema_migrations(db_engine)
        yield

    app = FastAPI(
        title="Loupe Server",
        version=cfg.server_version,
        description="Open-source backend API for Loupe (self-hosted & Loupe Cloud).",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.engine = db_engine
    app.state.session_factory = session_factory
    app.state.storage = storage_backend
    app.state.factory_ca_pubkey = factory_ca_pubkey

    cors_origins = cfg.cors_origin_list
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials="*" not in cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Core open-source routers
    app.include_router(system.router)
    app.include_router(auth.router)
    app.include_router(auth.web_router)
    app.include_router(devices.router)
    app.include_router(captures.router)
    app.include_router(ai.router)

    # Proprietary Loupe Ops & Commerce module (feature-flagged)
    if cfg.enable_ops_module:
        from loupe_api.routers.ops import admin_api, admin_ui, stripe_routes

        app.include_router(stripe_routes.router)
        app.include_router(admin_api.router)
        app.include_router(admin_ui.router)

    return app


app = create_app()
