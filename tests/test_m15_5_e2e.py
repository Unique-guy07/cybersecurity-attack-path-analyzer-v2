"""M15.5 End-to-End Integration, Safety, and State-Loss Verification Tests."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from fastapi.testclient import TestClient

from attack_path_analyzer.api import create_app
from attack_path_analyzer.api.config import ApiSettings
from attack_path_analyzer.remediation import SIMULATION_DISCLAIMER
from attack_path_analyzer.security_serialization import serialize_assessment_bundle
from tests.test_attack_transition_integration import TestAttackTransitionIntegration


FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class M155EndToEndTests(unittest.TestCase):
    def _security_bundle_payload(self) -> tuple[dict, str, str, str, str]:
        helper = TestAttackTransitionIntegration()
        helper.setUp()
        bundle_dict = serialize_assessment_bundle(
            helper.bundle.assessment,
            assets=helper.bundle.assets,
            hosts=helper.bundle.hosts,
            services=helper.bundle.services,
            observations=helper.bundle.observations,
            evidence=helper.bundle.evidence,
            findings=helper.bundle.findings,
            transitions=helper.bundle.transitions,
        )
        payload = {
            "assessment_mode": "security_assessment",
            "name": "M15.5 Security Bundle E2E",
            "operator": "m15.5-test",
            "authorization_scope": ["10.0.0.0/16"],
            "granularity": "host",
            "bundle_json": bundle_dict,
            "entry_points": [
                {
                    "entry_point_id": helper.entry_point.entry_point_id,
                    "assessment_id": helper.entry_point.assessment_id,
                    "asset_id": helper.entry_point.asset_id,
                    "label": helper.entry_point.label,
                }
            ],
            "scenario_context": {
                "network_reachable": True,
                "firewall_blocked": False,
                "exploit_mitigated": False,
            },
        }
        return (
            payload,
            helper.f1.finding_id,
            helper.svc2.record_id,
            helper.host2_asset.record_id,
        )

    def test_legacy_workflow_returns_paths_critical_components_simulation_and_reports(self) -> None:
        client = TestClient(create_app())
        network = json.loads((EXAMPLES / "enterprise_network.json").read_text(encoding="utf-8"))
        created = client.post(
            "/api/v1/assessments",
            json={"assessment_mode": "legacy_network", "name": "Enterprise Legacy", "network": network},
        )
        self.assertEqual(created.status_code, 201, created.text)
        assessment_id = created.json()["assessment_id"]

        topo = client.get(f"/api/v1/assessments/{assessment_id}/topology")
        self.assertEqual(topo.status_code, 200)
        self.assertEqual(len(topo.json()["nodes"]), 8)
        self.assertEqual(len(topo.json()["edges"]), 8)

        paths = client.get(f"/api/v1/assessments/{assessment_id}/paths")
        self.assertEqual(paths.status_code, 200)
        pdata = paths.json()
        self.assertEqual(len(pdata["paths"]), 4)
        self.assertTrue(all(len(p["nodes"]) >= 2 for p in pdata["paths"]))
        self.assertTrue(any(n["is_critical"] for n in pdata["critical_nodes"]))
        self.assertTrue(any(e["is_critical"] for e in pdata["critical_edges"]))

        for restricted in ("findings", "risk-summary", "recommendations"):
            resp = client.get(f"/api/v1/assessments/{assessment_id}/{restricted}")
            self.assertEqual(resp.status_code, 409)

        sim = client.post(
            f"/api/v1/assessments/{assessment_id}/simulations",
            json={
                "disabled_nodes": ["Admin-Jumpbox"],
                "disabled_edges": [["DMZ-Web", "App-Server"]],
                "actions": [],
                "max_paths": 100,
            },
        )
        self.assertEqual(sim.status_code, 201, sim.text)
        sdata = sim.json()
        self.assertEqual(sdata["disclaimer"], SIMULATION_DISCLAIMER)
        self.assertTrue(sdata["result"]["reachability_reduced"])

        for fmt in ("json", "text"):
            rep = client.get(f"/api/v1/assessments/{assessment_id}/reports/export?format={fmt}")
            self.assertEqual(rep.status_code, 200)
            self.assertIn(f"assessment-{assessment_id}.", rep.headers.get("content-disposition", ""))

    def test_security_bundle_workflow_and_m14_simulation_safety(self) -> None:
        client = TestClient(create_app())
        payload, finding_id, service_id, host2_asset_id = self._security_bundle_payload()

        created = client.post("/api/v1/assessments", json=payload)
        self.assertEqual(created.status_code, 201, created.text)
        body = created.json()
        assessment_id = body["assessment_id"]
        self.assertEqual(body["assessment_mode"], "security_assessment")
        self.assertEqual(body["data_origin"], "uploaded")

        topo = client.get(f"/api/v1/assessments/{assessment_id}/topology").json()
        self.assertEqual(len(topo["nodes"]), 3)
        self.assertGreaterEqual(len(topo["edges"]), 2)

        paths = client.get(f"/api/v1/assessments/{assessment_id}/paths").json()
        self.assertGreaterEqual(len(paths["paths"]), 1)
        self.assertFalse(paths["paths"][0]["path_verified"])

        findings = client.get(f"/api/v1/assessments/{assessment_id}/findings").json()
        self.assertEqual(len(findings["findings"]), 2)
        self.assertTrue(all(f["verification_status"] == "unverified" for f in findings["findings"]))

        risk = client.get(f"/api/v1/assessments/{assessment_id}/risk-summary").json()
        self.assertEqual(risk["summary"]["calculation_version"], "m13-v2")
        self.assertEqual(risk["summary"]["accepted_maxima"][0]["score_status"], "unavailable")
        self.assertIsNotNone(risk["summary"]["potential_unverified_maxima"][0]["maximum"])

        recs = client.get(f"/api/v1/assessments/{assessment_id}/recommendations").json()
        self.assertGreaterEqual(len(recs["recommendations"]), 1)
        self.assertTrue(all(r["verification_status"] == "unverified" for r in recs["recommendations"]))

        for action in (
            {"action_type": "patch_finding", "label": "Patch finding", "target_finding_ids": [finding_id]},
            {"action_type": "disable_service", "label": "Disable svc", "target_service_ids": [service_id]},
            {"action_type": "isolate_asset", "label": "Isolate jump", "target_asset_ids": [host2_asset_id]},
        ):
            sim = client.post(
                f"/api/v1/assessments/{assessment_id}/simulations",
                json={"disabled_nodes": [], "disabled_edges": [], "actions": [action], "max_paths": 100},
            )
            self.assertEqual(sim.status_code, 201, sim.text)
            sjson = sim.json()
            self.assertEqual(sjson["disclaimer"], SIMULATION_DISCLAIMER)
            self.assertEqual(sjson["result"]["verification_status"], "unverified")
            self.assertIn("delta_summary", sjson)
            fetched = client.get(f"/api/v1/assessments/{assessment_id}/simulations/{sjson['simulation_id']}")
            self.assertEqual(fetched.status_code, 200)

    def test_security_controls_and_process_local_state_loss(self) -> None:
        app1 = create_app()
        client1 = TestClient(app1)
        health = client1.get("/api/v1/health").json()
        self.assertFalse(health["live_collection_enabled"])

        live_denied = client1.post(
            "/api/v1/assessments",
            json={"assessment_mode": "security_assessment", "live_collection": True},
        )
        self.assertEqual(live_denied.status_code, 403)

        nmap_xml = (FIXTURES / "nmap_sample_dmz.xml").read_bytes()
        out_of_scope = client1.post(
            "/api/v1/assessments",
            data={
                "payload": json.dumps(
                    {
                        "assessment_mode": "security_assessment",
                        "name": "Out of scope check",
                        "authorization_scope": ["10.0.0.0/8"],
                        "scope": {"included": ["10.0.0.0/8"], "excluded": []},
                        "targets": ["192.0.2.10"],
                    }
                )
            },
            files={"nmap_xml": ("scan.xml", nmap_xml, "application/xml")},
        )
        self.assertEqual(out_of_scope.status_code, 400)
        self.assertEqual(out_of_scope.json()["error"]["code"], "out_of_scope_target")

        created = client1.post(
            "/api/v1/assessments",
            data={
                "payload": json.dumps(
                    {
                        "assessment_mode": "security_assessment",
                        "name": "Before restart",
                        "authorization_scope": ["192.0.2.0/24"],
                        "scope": {"included": ["192.0.2.0/24"], "excluded": []},
                        "targets": ["192.0.2.10"],
                    }
                )
            },
            files={"nmap_xml": ("scan.xml", nmap_xml, "application/xml")},
        )
        self.assertEqual(created.status_code, 201)
        aid = created.json()["assessment_id"]
        self.assertEqual(client1.get(f"/api/v1/assessments/{aid}").status_code, 200)

        # Simulate server restart via fresh app instance (process-local memory cleared)
        client2 = TestClient(create_app(ApiSettings()))
        self.assertEqual(client2.get("/api/v1/assessments").json()["assessments"], [])
        missing = client2.get(f"/api/v1/assessments/{aid}")
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.json()["error"]["code"], "assessment_not_found")


if __name__ == "__main__":
    unittest.main()
