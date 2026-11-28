from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

router = APIRouter()


@router.get("/assessments/{assessment_id}/reports/export")
def export_report(assessment_id: str, request: Request, format: str = "json"):
    if format not in {"json", "text"}:
        from ..errors import ApiError
        raise ApiError(422, "invalid_format", "format must be json or text")
    body, media_type = request.app.state.assessment_service.report(
        request.app.state.assessment_service.get(assessment_id), format
    )
    return Response(content=body, media_type=media_type, headers={"Content-Disposition": f"attachment; filename=assessment-{assessment_id}.{ 'txt' if format == 'text' else 'json' }"})
