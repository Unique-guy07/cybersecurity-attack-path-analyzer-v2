"""Focused M15.2 API contract and mode-separation tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from attack_path_analyzer.api import create_app


NETWORK = {
    "schema_version": "1.0",
    "nodes": [
        {"id": "N1", "label": "Entry", "node_type": "workstation", "is_entry_point": True},
        {"id": "N2", "label": "Database", "node_type": "database", "is_protected_target": True},
    ],
    "edges": [{"source": "N1", "target": "N2"}],
}


class M152ApiTests(unittest.TestCase):
    def test_health_and_openapi(self) -> None:
        client = TestClient(create_app())
        self.assertEqual(client.get("/api/v1/health").json()["status"], "ok")
        document = client.get("/openapi.json").json()
        self.assertIn("/api/v1/assessments", document["paths"])
        self.assertIn("/api/v1/assessments/{assessment_id}/simulations", document["paths"])


    def test_legacy_assessment_and_legacy_mode_restrictions(self) -> None:
        client = TestClient(create_app())
        created = client.post("/api/v1/assessments", json={"assessment_mode": "legacy_network", "network": NETWORK})
        self.assertEqual(created.status_code, 201)
        assessment_id = created.json()["assessment_id"]
        self.assertEqual(client.get("/api/v1/assessments").status_code, 200)
        self.assertEqual(client.get(f"/api/v1/assessments/{assessment_id}/topology").status_code, 200)
        self.assertEqual(client.get(f"/api/v1/assessments/{assessment_id}/findings").status_code, 409)
        self.assertEqual(client.get(f"/api/v1/assessments/{assessment_id}/risk-summary").status_code, 409)
        self.assertEqual(client.get(f"/api/v1/assessments/{assessment_id}/recommendations").status_code, 409)


    def test_validation_and_safe_errors(self) -> None:
        client = TestClient(create_app())
        invalid = client.post("/api/v1/assessments", json={"assessment_mode": "unknown"})
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn("traceback", invalid.text.lower())
        missing = client.get("/api/v1/assessments/not-present")
        self.assertEqual(missing.status_code, 404)
        self.assertNotIn("internal", missing.text.lower())


    def test_live_collection_is_server_disabled(self) -> None:
        client = TestClient(create_app())
        response = client.post("/api/v1/assessments", json={"live_collection": True})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "live_collection_disabled")
