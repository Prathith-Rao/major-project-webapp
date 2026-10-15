"""FastAPI entry point: run uvicorn app.main:app from backend/."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api.routes.health import router as health_router
from .api.routes.email import router as email_router
from .api.routes.url import router as url_router
from .api.routes.network import router as network_router
from app.api.routes.interpretation import router as interpretation_router

from .core.config import settings
from .core.model_registry import ModelRegistry


@asynccontextmanager
async def lifespan(
    app: FastAPI,
) -> AsyncIterator[None]:

    # Load frozen models once during application startup.
    app.state.model_registry = ModelRegistry(
        settings.model_artifacts_dir
    )

    try:
        yield
    finally:
        app.state.model_registry = None


app = FastAPI(
    title="Cybersecurity Research API",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=[
        "GET",
        "POST",
    ],
    allow_headers=[
        "Content-Type",
    ],
)


app.include_router(
    health_router,
    prefix="/api",
    tags=["System"],
)


app.include_router(
    email_router,
    prefix="/api/v1",
    tags=["Email Analysis"],
)


app.include_router(
    url_router,
    prefix="/api/v1",
    tags=["URL Analysis"],
)


app.include_router(
    network_router,
    prefix="/api/v1",
    tags=["Network Analysis"],
)

app.include_router(
    interpretation_router,
    prefix="/api/v1/interpret",
    tags=["AI Interpretation"],
)