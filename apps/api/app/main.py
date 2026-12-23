"""FastAPI application entrypoint for CrucibleOS."""

import json

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import get_settings


async def _invalid_request(_request: Request, exc: RequestValidationError) -> Response:
    """Report what was wrong without echoing the input, which may not even be encodable."""
    errors = [{"loc": e["loc"], "msg": e["msg"].removeprefix("Value error, ")} for e in exc.errors()]
    return Response(json.dumps({"detail": errors}), status_code=422, media_type="application/json")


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
    app.add_exception_handler(RequestValidationError, _invalid_request)  # type: ignore[arg-type]
    app.include_router(router)
    return app


app = create_app()
