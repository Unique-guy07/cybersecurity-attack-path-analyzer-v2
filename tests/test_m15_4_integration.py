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

    def test_security_upload_accepts_real_nmap_doctype_and_rejects_dtd_declarations(self) -> None:
        client = TestClient(create_app())
        real_nmap_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b"<!DOCTYPE nmaprun>\n"
            b'<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" type="text/xsl"?>\n'
            b'<nmaprun scanner="nmap" version="7.993" xmloutputversion="1.05">\n'
            b'<host><status state="up" reason="localhost-response" reason_ttl="0"/>\n'
            b'<address addr="127.0.0.1" addrtype="ipv4"/>\n'
            b'<hostnames><hostname name="localhost" type="PTR"/></hostnames>\n'
            b"<ports>\n"
            b'<port protocol="tcp" portid="135"><state state="open" reason="syn-ack"/><service name="msrpc" product="Microsoft Windows RPC"/></port>\n'
            b'<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds"/></port>\n'
            b'<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="mysql" product="MySQL" version="8.0.46"/></port>\n'
            b'<port protocol="tcp" portid="8000"><state state="open" reason="syn-ack"/><service name="http" product="Uvicorn"/></port>\n'
            b"</ports></host>\n"
            b"</nmaprun>\n"
        )
        payload = {
            "assessment_mode": "security_assessment",
            "name": "Localhost Security Assessment",
            "operator": "frontend",
            "authorization_scope": ["127.0.0.1/32"],
            "granularity": "host",
            "scope": {"included": ["127.0.0.1/32"], "excluded": []},
            "targets": ["127.0.0.1"],
            "config": {"max_paths": 100},
        }
        created = client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("localhost_scan.xml", real_nmap_xml, "text/xml")},
        )
        self.assertEqual(created.status_code, 201, created.text)
        body = created.json()
        self.assertEqual(body["assessment_mode"], "security_assessment")
        self.assertEqual(body["data_origin"], "uploaded")
        self.assertEqual(body["status"], "completed")

        topology = client.get(f"/api/v1/assessments/{body['assessment_id']}/topology")
        self.assertEqual(topology.status_code, 200, topology.text)
        self.assertEqual(len(topology.json()["nodes"]), 1)

        # Verify actual localhost_scan.xml end-to-end risk, coverage, warnings, and asset enrichment
        real_localhost_xml = (Path(__file__).resolve().parent.parent / "localhost_scan.xml").read_bytes()
        lh_created = client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": ("localhost_scan.xml", real_localhost_xml, "text/xml")},
        )
        self.assertEqual(lh_created.status_code, 201, lh_created.text)
        lh_id = lh_created.json()["assessment_id"]
        self.assertTrue(
            any("vulnerability intelligence source is unavailable" in w.lower() for w in lh_created.json()["warnings"])
        )

        lh_topo = client.get(f"/api/v1/assessments/{lh_id}/topology").json()
        self.assertEqual(len(lh_topo["nodes"]), 1)
        self.assertEqual(lh_topo["nodes"][0]["label"], "localhost")
        self.assertEqual(len(lh_topo["edges"]), 0)

        lh_findings = client.get(f"/api/v1/assessments/{lh_id}/findings").json()
        self.assertEqual(lh_findings["findings"], [])

        lh_risk = client.get(f"/api/v1/assessments/{lh_id}/risk-summary").json()
        summary = lh_risk["summary"]
        self.assertEqual(len(summary["asset_summaries"]), 5)
        self.assertEqual(summary["coverage_counts"], {"assessment_incomplete": 5})
        self.assertEqual(summary["accepted_maxima"][0]["score_status"], "unavailable")
        self.assertEqual(summary["potential_unverified_maxima"][0]["score_status"], "unavailable")
        asset_types = {item.get("asset_type") for item in summary["asset_summaries"]}
        self.assertEqual(asset_types, {"host", "service"})
        asset_names = [item.get("asset_name", "") for item in summary["asset_summaries"]]
        self.assertTrue(any("localhost" in name for name in asset_names))
        self.assertTrue(any("3306/tcp" in name and "MySQL 8.0.46" in name for name in asset_names))

        for bad_xml in (
            b"<!DOCTYPE nmaprun [<!ENTITY x 'boom'>]><nmaprun/>",
            b'<!DOCTYPE nmaprun SYSTEM "http://example.com/nmap.dtd"><nmaprun/>',
        ):
            rejected = client.post(
                "/api/v1/assessments",
                data={"payload": json.dumps(payload)},
                files={"nmap_xml": ("evil.xml", bad_xml, "text/xml")},
            )
            self.assertEqual(rejected.status_code, 400)
            self.assertEqual(rejected.json()["error"]["code"], "assessment_failed")


if __name__ == "__main__":
    unittest.main()
