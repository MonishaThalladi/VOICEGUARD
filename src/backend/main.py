"""FastAPI application entrypoint, lifespan initialization, payload guards, and error handlers."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from src.backend.api.routes import router as api_v1_router
from src.backend.api.ui_routes import ui_router
from src.backend.core.config import get_settings
from src.backend.core.exceptions import VoiceGuardError
from src.backend.core.logging import logger
from src.backend.database.init_db import initialize_database


STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema, default policies, and idempotent demo records on startup."""
    initialize_database()
    yield


def create_app() -> FastAPI:
    """FastAPI application factory."""
    settings = get_settings()
    app = FastAPI(
        title="VOICEGUARD — AI Voice Agent Safety & Invariant Verification",
        description=(
            "Enterprise auditing platform for structured voice-agent transcripts. "
            "Detects privacy, financial/legal, conversational, and AI-specific risks with immutable evidence."
        ),
        version=settings.app_version,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def payload_size_guard(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.max_payload_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "code": "PAYLOAD_TOO_LARGE",
                                "message": f"Request payload exceeds maximum size of {settings.max_payload_bytes} bytes.",
                                "details": {"max_payload_bytes": settings.max_payload_bytes},
                            }
                        },
                    )
            except ValueError:
                pass
        return await call_next(request)

    @app.exception_handler(VoiceGuardError)
    async def handle_domain_error(_request: Request, exc: VoiceGuardError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": exc.details,
                }
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "message": "Incoming request failed schema validation.",
                    "details": {"errors": exc.errors()},
                }
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server error", exc_info=exc)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal error occurred.",
                    "details": {},
                }
            },
        )

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(api_v1_router)
    app.include_router(ui_router)
    return app


app = create_app()
