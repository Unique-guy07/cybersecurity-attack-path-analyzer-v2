"""FastAPI application factory and public M15.2 entry point."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware

from .config import ApiSettings
from .errors import ApiError, api_error_handler, unexpected_error_handler, validation_error_handler
from .service import AssessmentService
from .routers import assessments, reports, simulations


def create_app(settings: ApiSettings | None = None, service: AssessmentService | None = None) -> FastAPI:
    active_settings = settings or ApiSettings.from_env()
    app = FastAPI(title="Cybersecurity Attack Path Analyzer API", version="0.15.2")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(active_settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )
    app.state.assessment_service = service or AssessmentService(active_settings)
    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(Exception, unexpected_error_handler)

    @app.get("/api/v1/health", tags=["system"])
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "cybersecurity-attack-path-analyzer",
            "version": "0.15.2",
            "live_collection_enabled": active_settings.enable_live_collection,
            "vulnerability_source_configured": bool(
                active_settings.vuln_cache_path or active_settings.vuln_fixtures_dir
            ),
        }

    app.include_router(assessments.router, prefix=active_settings.api_prefix, tags=["assessments"])
    app.include_router(simulations.router, prefix=active_settings.api_prefix, tags=["simulations"])
    app.include_router(reports.router, prefix=active_settings.api_prefix, tags=["reports"])
    return app


app = create_app()

__all__ = ["app", "create_app"]
