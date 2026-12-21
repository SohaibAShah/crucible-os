"""FastAPI application entrypoint for CrucibleOS."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import get_settings


def create_app() -> FastAPI:
    """Create and configure the CrucibleOS FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title="CrucibleOS Certification Engine",
        version="0.1.0",
        description="Enterprise AI Pre-Deployment Certification, Red-Teaming & 4-Layer Auto-Hardening API",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition"],
    )
    app.include_router(router)
    return app


app = create_app()
