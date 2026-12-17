"""FastAPI application factory and lifespan management for NetPrism."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes import api_router, ws_router
from backend.app.core.config import Settings, get_settings
from backend.app.core.logging import setup_logging
from backend.app.core.runtime import NetPrismRuntime

ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        setup_logging(resolved_settings.LOG_LEVEL)
        runtime = NetPrismRuntime(resolved_settings)
        application.state.runtime = runtime
        await runtime.startup()
        try:
            yield
        finally:
            await runtime.shutdown()

    application = FastAPI(
        title="NetPrism ETA API",
        description="Real-Time Encrypted Network Traffic Analysis & Multi-Model AI Platform",
        version="1.0.0",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(api_router)
    application.include_router(ws_router)
    return application


app = create_app()
