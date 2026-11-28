from __future__ import annotations

from fastapi import APIRouter, Request

from ..schemas import SimulationRequest, SimulationResponse

router = APIRouter()


@router.post("/assessments/{assessment_id}/simulations", status_code=201, response_model=SimulationResponse)
def create_simulation(assessment_id: str, payload: SimulationRequest, request: Request):
    return request.app.state.assessment_service.simulate(assessment_id, payload)


@router.get("/assessments/{assessment_id}/simulations/{simulation_id}", response_model=SimulationResponse)
def get_simulation(assessment_id: str, simulation_id: str, request: Request):
    return request.app.state.assessment_service.get_simulation(assessment_id, simulation_id)
