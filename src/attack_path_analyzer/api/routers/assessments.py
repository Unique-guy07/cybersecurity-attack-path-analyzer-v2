from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, File, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from ..errors import ApiError
from ..schemas import AssessmentListResponse, AssessmentResponse, CreateAssessmentRequest
from ..service import AssessmentService

router = APIRouter()


def service(request: Request) -> AssessmentService:
    return request.app.state.assessment_service


def response(request: Request, result: Any) -> dict[str, Any]:
    return service(request).status(result)


@router.get("/assessments", response_model=AssessmentListResponse)
def list_assessments(request: Request) -> dict[str, Any]:
    return {"assessments": [response(request, item) for item in service(request).list()]}


async def parse_create_request(request: Request) -> tuple[CreateAssessmentRequest, bytes | None]:
    content_type = request.headers.get("content-type", "").lower()
    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        raw_payload = form.get("payload") or form.get("request")
        if raw_payload is None:
            raise ApiError(400, "payload_required", "Multipart requests require a JSON payload field")
        try:
            payload = json.loads(str(raw_payload))
        except json.JSONDecodeError as exc:
            raise ApiError(422, "invalid_json", "The multipart payload is not valid JSON") from exc
        upload = form.get("file") or form.get("nmap_xml")
        content = None
        if isinstance(upload, UploadFile) or hasattr(upload, "read"):
            filename = getattr(upload, "filename", None) or ""
            upload_content_type = (getattr(upload, "content_type", None) or "").lower()
            allowed_content_types = {"", "application/octet-stream", "application/xml", "text/xml"}
            if not filename.lower().endswith(".xml") or upload_content_type not in allowed_content_types:
                await upload.close()
                raise ApiError(415, "unsupported_upload_type", "Only Nmap XML uploads are supported")
            try:
                content = await upload.read(service(request).settings.max_upload_bytes + 1)
            finally:
                await upload.close()
            if not content:
                raise ApiError(400, "empty_upload", "The uploaded Nmap XML artifact is empty")
        try:
            return CreateAssessmentRequest.model_validate(payload), content
        except ValidationError as exc:
            raise ApiError(422, "validation_error", "Request validation failed", details=[{"location": list(item.get("loc", ())), "message": item.get("msg", "invalid value")} for item in exc.errors()]) from exc
    try:
        payload = await request.json()
    except Exception as exc:
        raise ApiError(422, "invalid_json", "Request body must be valid JSON") from exc
    try:
        return CreateAssessmentRequest.model_validate(payload), None
    except ValidationError as exc:
        raise ApiError(422, "validation_error", "Request validation failed", details=[{"location": list(item.get("loc", ())), "message": item.get("msg", "invalid value")} for item in exc.errors()]) from exc


@router.post("/assessments", status_code=201, response_model=AssessmentResponse)
async def create_assessment(request: Request) -> dict[str, Any]:
    payload, upload = await parse_create_request(request)
    result = service(request).create(payload, nmap_xml=upload)
    return response(request, result)


@router.get("/assessments/{assessment_id}", response_model=AssessmentResponse)
def get_assessment(assessment_id: str, request: Request) -> dict[str, Any]:
    return response(request, service(request).get(assessment_id))


def section(kind: str):
    def handler(assessment_id: str, request: Request) -> dict[str, Any]:
        return service(request).section(service(request).get(assessment_id), kind)
    return handler


router.add_api_route("/assessments/{assessment_id}/topology", section("topology"), methods=["GET"])
router.add_api_route("/assessments/{assessment_id}/paths", section("paths"), methods=["GET"])
router.add_api_route("/assessments/{assessment_id}/findings", section("findings"), methods=["GET"])
router.add_api_route("/assessments/{assessment_id}/risk-summary", section("risk-summary"), methods=["GET"])
router.add_api_route("/assessments/{assessment_id}/recommendations", section("recommendations"), methods=["GET"])
