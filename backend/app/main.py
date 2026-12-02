"""
TrustLens AI — FastAPI backend entry point.
"""

import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import health
from app.api import analyze
from app.api import history as history_router
from app.api.history import init_history_db
from app.core.config import settings

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("TrustLens AI starting up (env=%s)", settings.app_env)
    init_history_db()
    yield
    logger.info("TrustLens AI shutting down")


def create_app() -> FastAPI:
    app = FastAPI(
        title="TrustLens AI",
        description="Think Before You Click — AI-powered scam and phishing analysis.",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router,          prefix="/api")
    app.include_router(analyze.router,         prefix="/api")
    app.include_router(history_router.router,  prefix="/api")

    return app


app = create_app()
