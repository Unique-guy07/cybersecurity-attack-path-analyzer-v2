"""M15.4 real-backend contract and browser-integration checks."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from fastapi.testclient import TestClient

from attack_path_analyzer.api import create_app
from attack_path_analyzer.api.config import ApiSettings


FIXTURES = Path(__file__).parent / "fixtures"
NMAP_XML = (FIXTURES / "nmap_sample_dmz.xml").read_bytes()
NETWORK = {
    "schema_version": "1.0",
    "nodes": [
        {"id": "N1", "label": "Entry", "node_type": "workstation", "is_entry_point": True},
        {"id": "N2", "label": "Database", "node_type": "database", "is_protected_target": True},
    ],
    "edges": [{"source": "N1", "target": "N2"}],
}


class M154IntegrationTests(unittest.TestCase):
    def test_cors_allows_local_frontend_and_rejects_unknown_origin(self) -> None:
        client = TestClient(create_app())
        allowed = client.options(
            "/api/v1/assessments",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed.headers.get("access-control-allow-origin"), "http://localhost:5173")

        unknown = client.options(
            "/api/v1/assessments",
            headers={
                "Origin": "http://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertNotEqual(unknown.headers.get("access-control-allow-origin"), "http://evil.example")

    def test_legacy_workflow_covers_sections_simulation_and_reports(self) -> None:
        client = TestClient(create_app())
        created = client.post("/api/v1/assessments", json={"assessment_mode": "legacy_network", "network": NETWORK})
        self.assertEqual(created.status_code, 201)
        assessment_id = created.json()["assessment_id"]

        for section in ("topology", "paths"):
            self.assertEqual(client.get(f"/api/v1/assessments/{assessment_id}/{section}").status_code, 200)
        simulation = client.post(
            f"/api/v1/assessments/{assessment_id}/simulations",
            json={"disabled_nodes": [], "disabled_edges": [["N1", "N2"]], "actions": [], "max_paths": 10},
        )
        self.assertEqual(simulation.status_code, 201)
        self.assertIn("no real system configuration was changed or verified", simulation.json()["disclaimer"].lower())
        for fmt, media_type in (("json", "application/json"), ("text", "text/plain")):
            report = client.get(f"/api/v1/assessments/{assessment_id}/reports/export?format={fmt}")
            self.assertEqual(report.status_code, 200)
            self.assertIn(media_type, report.headers.get("content-type", ""))

    def test_security_upload_workflow_covers_all_read_sections_and_reports(self) -> None:
        client = TestClient(create_app())
        payload = {
            "assessment_mode": "security_assessment",
            "name": "M15.4 security integration",
            "operator": "integration-test",
            "authorization_scope": ["192.0.2.0/24"],
            "scope": {"included": ["192.0.2.0/24"], "excluded": []},
            "targets": ["192.0.2.10"],
            "granularity": "host",
        }
        created = client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("scan.xml", NMAP_XML, "application/xml")},
        )
        self.assertEqual(created.status_code, 201, created.text)
        body = created.json()
        self.assertEqual(body["assessment_mode"], "security_assessment")
        self.assertEqual(body["data_origin"], "uploaded")
        assessment_id = body["assessment_id"]

        for section in ("topology", "paths", "findings", "risk-summary", "recommendations"):
            response = client.get(f"/api/v1/assessments/{assessment_id}/{section}")
            self.assertEqual(response.status_code, 200, response.text)
        for fmt in ("json", "text"):
            self.assertEqual(client.get(f"/api/v1/assessments/{assessment_id}/reports/export?format={fmt}").status_code, 200)

    def test_upload_errors_are_safe_and_distinguishable(self) -> None:
        client = TestClient(create_app())
        payload = {"assessment_mode": "security_assessment", "scope": {"included": ["192.0.2.0/24"], "excluded": []}}
        unsupported = client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("scan.txt", b"not xml", "text/plain")},
        )
        self.assertEqual(unsupported.status_code, 415)
        self.assertEqual(unsupported.json()["error"]["code"], "unsupported_upload_type")

        empty = client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("scan.xml", b"", "application/xml")},
        )
        self.assertEqual(empty.status_code, 400)
        self.assertEqual(empty.json()["error"]["code"], "empty_upload")

        invalid = client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("scan.xml", b"<nmaprun>", "application/xml")},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.json()["error"]["code"], "assessment_failed")

        limited = TestClient(create_app(ApiSettings(max_upload_bytes=8)))
        oversized = limited.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("scan.xml", NMAP_XML, "application/xml")},
        )
        self.assertEqual(oversized.status_code, 413)
        self.assertEqual(oversized.json()["error"]["code"], "upload_too_large")


if __name__ == "__main__":
    unittest.main()
