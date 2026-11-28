"""Safe, stable API error handling."""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str, *, details: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details


def _body(code: str, message: str, details: Any = None) -> dict[str, Any]:
    result = {"error": {"code": code, "message": message}}
    if details is not None:
        result["error"]["details"] = details
    return result


async def api_error_handler(_: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content=_body(exc.code, exc.message, exc.details))


async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    details = [{"location": list(item.get("loc", ())), "message": item.get("msg", "invalid value")} for item in exc.errors()]
    return JSONResponse(status_code=422, content=_body("validation_error", "Request validation failed", details))


async def unexpected_error_handler(_: Request, __: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content=_body("internal_error", "The request could not be completed"))
