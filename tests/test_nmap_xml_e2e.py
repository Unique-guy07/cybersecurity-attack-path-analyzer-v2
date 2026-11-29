"""End-to-end API tests for Nmap XML assessments (M8-M15)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from fastapi.testclient import TestClient

from attack_path_analyzer.api import create_app
from attack_path_analyzer.api.config import ApiSettings
from attack_path_analyzer.vulnerability.cache import SqliteVulnerabilityCache
from attack_path_analyzer.vulnerability.nvd import OfflineNvdFixtureProvider, parse_nvd_response

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_VULN = Path(__file__).parent / "fixtures" / "vulnerability"


class NmapXmlEndToEndTests(unittest.TestCase):
    def _upload_nmap(
        self,
        client: TestClient,
        xml_name: str,
        payload: dict,
    ):
        xml_bytes = (ROOT / xml_name).read_bytes()
        return client.post(
            "/api/v1/assessments",
            data={"payload": json.dumps(payload)},
            files={"nmap_xml": (xml_name, xml_bytes, "application/xml")},
        )

    def test_no_vulnerability_source_configured_does_not_fallback_to_fixtures(self) -> None:
        client = TestClient(create_app(ApiSettings()))
        resp = self._upload_nmap(
            client,
            "03_vulnerable_lab.xml",
            {
                "assessment_mode": "security_assessment",
                "name": "No Vuln Source",
                "authorization_scope": ["172.16.50.0/24"],
                "scope": {"included": ["172.16.50.0/24"], "excluded": []},
                "entry_point_hosts": ["172.16.50.10"],
                "protected_target_hosts": ["172.16.50.13"],
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        aid = resp.json()["assessment_id"]
        findings = client.get(f"/api/v1/assessments/{aid}/findings").json()
        self.assertEqual(findings["findings"], [])
        self.assertTrue(
            any("Vulnerability intelligence source is unavailable" in w for w in findings["warnings"])
        )
        risk = client.get(f"/api/v1/assessments/{aid}/risk-summary").json()
        self.assertGreater(risk["summary"]["coverage_counts"].get("assessment_incomplete", 0), 0)

    def test_clean_office_xml_with_fixture_produces_zero_findings(self) -> None:
        settings = ApiSettings(vuln_fixtures_dir=str(FIXTURES_VULN))
        client = TestClient(create_app(settings))
        resp = self._upload_nmap(
            client,
            "01_clean_small_office.xml",
            {
                "assessment_mode": "security_assessment",
                "name": "Clean Small Office",
                "authorization_scope": ["192.168.10.0/24"],
                "scope": {"included": ["192.168.10.0/24"], "excluded": []},
                "entry_point_hosts": ["192.168.10.1"],
                "protected_target_hosts": ["192.168.10.20"],
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        aid = resp.json()["assessment_id"]

        findings = client.get(f"/api/v1/assessments/{aid}/findings").json()
        self.assertEqual(findings["findings"], [])
        self.assertFalse(
            any("Vulnerability intelligence source is unavailable" in w for w in findings["warnings"])
        )

        paths = client.get(f"/api/v1/assessments/{aid}/paths").json()
        self.assertEqual(paths["paths"], [])
        self.assertTrue(any("No attack paths traced" in w for w in paths["warnings"]))

        risk = client.get(f"/api/v1/assessments/{aid}/risk-summary").json()
        self.assertEqual(risk["summary"]["potential_unverified_maxima"][0]["score_status"], "unavailable")
        self.assertEqual(risk["summary"]["accepted_maxima"][0]["score_status"], "unavailable")

        recs = client.get(f"/api/v1/assessments/{aid}/recommendations").json()
        self.assertEqual(recs["recommendations"], [])
        self.assertTrue(any("No recommendations generated" in w for w in recs["warnings"]))

    def test_vulnerable_lab_xml_full_e2e_workflow(self) -> None:
        settings = ApiSettings(vuln_fixtures_dir=str(FIXTURES_VULN))
        client = TestClient(create_app(settings))
        resp = self._upload_nmap(
            client,
            "03_vulnerable_lab.xml",
            {
                "assessment_mode": "security_assessment",
                "name": "Vulnerable Lab",
                "authorization_scope": ["172.16.50.0/24"],
                "scope": {"included": ["172.16.50.0/24"], "excluded": []},
                "entry_point_hosts": ["172.16.50.10"],
                "protected_target_hosts": ["172.16.50.13"],
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        aid = resp.json()["assessment_id"]

        topo = client.get(f"/api/v1/assessments/{aid}/topology").json()
        self.assertEqual(len(topo["nodes"]), 5)
        self.assertTrue(any(n["is_entry_point"] for n in topo["nodes"]))
        self.assertTrue(any(n["is_protected_target"] for n in topo["nodes"]))

        findings = client.get(f"/api/v1/assessments/{aid}/findings").json()
        self.assertGreater(len(findings["findings"]), 0)
        self.assertTrue(all(f["verification_status"] == "unverified" for f in findings["findings"]))
        self.assertTrue(
            all("Synthetic/demo offline fixture" in f["explanation"] for f in findings["findings"])
        )

        paths = client.get(f"/api/v1/assessments/{aid}/paths").json()
        self.assertGreater(len(paths["paths"]), 0)
        self.assertTrue(all(p["path_verified"] is False for p in paths["paths"]))

        risk = client.get(f"/api/v1/assessments/{aid}/risk-summary").json()
        self.assertEqual(risk["summary"]["accepted_maxima"][0]["score_status"], "unavailable")
        self.assertEqual(risk["summary"]["coverage_counts"].get("assessment_incomplete", 0), 0)
        self.assertGreater(risk["summary"]["coverage_counts"].get("assessed_with_risk", 0), 0)
        self.assertGreater(risk["summary"]["coverage_counts"].get("assessed_clean", 0), 0)

        summaries_by_id = {a["asset_id"]: a for a in risk["summary"]["asset_summaries"]}
        finding_asset_ids = {aid_ref for f in findings["findings"] for aid_ref in f["subject_asset_ids"]}
        for fid_asset in finding_asset_ids:
            self.assertIn(fid_asset, summaries_by_id)
            self.assertEqual(summaries_by_id[fid_asset]["coverage_state"], "assessed_with_risk")
            self.assertEqual(summaries_by_id[fid_asset]["risk_presence"], "risk_present")

        clean_assets = [a for a in risk["summary"]["asset_summaries"] if a["coverage_state"] == "assessed_clean"]
        self.assertTrue(all(a["asset_id"] not in finding_asset_ids for a in clean_assets))
        self.assertTrue(all(a["risk_presence"] == "none" for a in clean_assets))
        potential_buckets = [
            m
            for m in risk["summary"]["maxima"]
            if m["view"] in ("potential_unverified", "potential_incomplete")
            and m["dimension"] == "technical"
            and m["maximum"] is not None
        ]
        self.assertGreater(len(potential_buckets), 0)
        self.assertGreater(potential_buckets[0]["maximum"], 0)

        recs = client.get(f"/api/v1/assessments/{aid}/recommendations").json()
        self.assertGreater(len(recs["recommendations"]), 0)

        # Reject raw IP address as transition_id
        bad_sim = client.post(
            f"/api/v1/assessments/{aid}/simulations",
            json={
                "disabled_nodes": [],
                "disabled_edges": [],
                "actions": [
                    {
                        "action_type": "firewall_block",
                        "label": "Invalid IP target",
                        "target_transition_ids": ["172.16.50.10"],
                    }
                ],
                "max_paths": 100,
            },
        )
        self.assertEqual(bad_sim.status_code, 400)
        self.assertEqual(bad_sim.json()["error"]["code"], "invalid_simulation")

        # Succeed with real transition UUID from /paths
        first_tid = paths["paths"][0]["hops"][0]["representative_transition"]["transition_id"]
        good_sim = client.post(
            f"/api/v1/assessments/{aid}/simulations",
            json={
                "disabled_nodes": [],
                "disabled_edges": [],
                "actions": [
                    {
                        "action_type": "firewall_block",
                        "label": "Block first hop transition",
                        "target_transition_ids": [first_tid],
                    }
                ],
                "max_paths": 100,
            },
        )
        self.assertEqual(good_sim.status_code, 201, good_sim.text)
        self.assertEqual(good_sim.json()["result"]["verification_status"], "unverified")
        self.assertIn("delta_summary", good_sim.json())

    def test_industrial_it_ot_xml_models_cross_subnet_without_weakening_class_4(self) -> None:
        settings = ApiSettings(vuln_fixtures_dir=str(FIXTURES_VULN))
        client = TestClient(create_app(settings))
        resp = self._upload_nmap(
            client,
            "05_industrial_it_ot_network.xml",
            {
                "assessment_mode": "security_assessment",
                "name": "Industrial IT/OT",
                "authorization_scope": ["10.50.1.0/24", "10.50.2.0/24", "10.50.3.0/24"],
                "scope": {
                    "included": ["10.50.1.0/24", "10.50.2.0/24", "10.50.3.0/24"],
                    "excluded": [],
                },
                "entry_point_hosts": ["10.50.1.10"],
                "protected_target_hosts": ["10.50.3.10"],
                "modeled_reachability": [
                    {"source_host": "10.50.1.10", "target_host": "10.50.2.10"},
                    {"source_host": "10.50.2.10", "target_host": "10.50.3.10"},
                ],
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        aid = resp.json()["assessment_id"]

        paths = client.get(f"/api/v1/assessments/{aid}/paths").json()
        self.assertGreater(len(paths["paths"]), 0)
        self.assertTrue(all(p["path_verified"] is False for p in paths["paths"]))
        modeled_hops = [
            hop
            for p in paths["paths"]
            for hop in p["hops"]
            if hop["representative_transition"]["evidence_type"] == "modeled"
        ]
        self.assertGreater(len(modeled_hops), 0)

        # Unmodeled cross-subnet hosts (e.g., 10.50.1.20 -> 10.50.3.20) must not have edges
        topo = client.get(f"/api/v1/assessments/{aid}/topology").json()
        labels = {n["id"]: n["label"] for n in topo["nodes"]}
        edge_pairs = {(labels[e["source"]], labels[e["target"]]) for e in topo["edges"]}
        self.assertNotIn(("it-eng-ws-01.gridworks.local", "ot-plc-line1.gridworks.local"), edge_pairs)

        findings = client.get(f"/api/v1/assessments/{aid}/findings").json()
        self.assertEqual(len(findings["findings"]), 2)
        self.assertTrue(all(f["verification_status"] == "unverified" for f in findings["findings"]))

        risk = client.get(f"/api/v1/assessments/{aid}/risk-summary").json()
        self.assertEqual(risk["summary"]["accepted_maxima"][0]["score_status"], "unavailable")
        self.assertEqual(risk["summary"]["potential_unverified_maxima"][0]["score_status"], "complete")
        self.assertEqual(risk["summary"]["potential_unverified_maxima"][0]["maximum"], 25.0)

        recs = client.get(f"/api/v1/assessments/{aid}/recommendations").json()
        self.assertGreater(len(recs["recommendations"]), 0)

        first_tid = paths["paths"][0]["hops"][0]["representative_transition"]["transition_id"]
        sim = client.post(
            f"/api/v1/assessments/{aid}/simulations",
            json={
                "disabled_nodes": [],
                "disabled_edges": [],
                "actions": [
                    {
                        "action_type": "firewall_block",
                        "label": "Block IT to DMZ transition",
                        "target_transition_ids": [first_tid],
                    }
                ],
                "max_paths": 100,
            },
        )
        self.assertEqual(sim.status_code, 201, sim.text)
        self.assertEqual(sim.json()["status"], "completed")
        self.assertEqual(sim.json()["result"]["verification_status"], "unverified")

    def test_vulnerable_lab_with_explicit_scenario_context_populates_potential_unverified(self) -> None:
        settings = ApiSettings(vuln_fixtures_dir=str(FIXTURES_VULN))
        client = TestClient(create_app(settings))
        resp = self._upload_nmap(
            client,
            "03_vulnerable_lab.xml",
            {
                "assessment_mode": "security_assessment",
                "name": "Vulnerable Lab Stage C",
                "authorization_scope": ["172.16.50.0/24"],
                "scope": {"included": ["172.16.50.0/24"], "excluded": []},
                "entry_point_hosts": ["172.16.50.10"],
                "protected_target_hosts": ["172.16.50.13"],
                "scenario_context": {
                    "network_reachable": True,
                    "firewall_blocked": False,
                    "exploit_mitigated": False,
                },
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        aid = resp.json()["assessment_id"]
        risk = client.get(f"/api/v1/assessments/{aid}/risk-summary").json()
        self.assertEqual(risk["summary"]["accepted_maxima"][0]["score_status"], "unavailable")
        self.assertEqual(risk["summary"]["potential_unverified_maxima"][0]["score_status"], "complete")
        self.assertEqual(risk["summary"]["potential_unverified_maxima"][0]["maximum"], 37.5)

    def test_invalid_host_selection_returns_clear_error(self) -> None:
        settings = ApiSettings(vuln_fixtures_dir=str(FIXTURES_VULN))
        client = TestClient(create_app(settings))
        resp = self._upload_nmap(
            client,
            "03_vulnerable_lab.xml",
            {
                "assessment_mode": "security_assessment",
                "name": "Invalid Host",
                "authorization_scope": ["172.16.50.0/24"],
                "scope": {"included": ["172.16.50.0/24"], "excluded": []},
                "entry_point_hosts": ["172.16.50.250"],
            },
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"]["code"], "invalid_host_selection")

    def test_sqlite_cache_distinguishes_real_nvd_from_synthetic_fixture(self) -> None:
        nvd_data = json.loads((FIXTURES_VULN / "nvd_sample.json").read_text(encoding="utf-8"))
        records, _, _ = parse_nvd_response(nvd_data, source_id="nvd_cve_api_2.0")
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = str(Path(tmpdir) / "vuln_cache.sqlite")
            cache = SqliteVulnerabilityCache(cache_path)
            cache.open()
            try:
                for rec in records:
                    cache.store_record(rec)
            finally:
                cache.close()

            settings = ApiSettings(vuln_cache_path=cache_path)
            client = TestClient(create_app(settings))
            resp = self._upload_nmap(
                client,
                "03_vulnerable_lab.xml",
                {
                    "assessment_mode": "security_assessment",
                    "name": "Cached NVD Lab",
                    "authorization_scope": ["172.16.50.0/24"],
                    "scope": {"included": ["172.16.50.0/24"], "excluded": []},
                    "entry_point_hosts": ["172.16.50.10"],
                    "protected_target_hosts": ["172.16.50.13"],
                },
            )
            self.assertEqual(resp.status_code, 201, resp.text)
            aid = resp.json()["assessment_id"]
            findings = client.get(f"/api/v1/assessments/{aid}/findings").json()
            self.assertGreater(len(findings["findings"]), 0)
            self.assertFalse(
                any("Synthetic/demo offline fixture" in f["explanation"] for f in findings["findings"])
            )
            self.assertFalse(
                any("offline fixture source" in w for w in findings["warnings"])
            )


if __name__ == "__main__":
    unittest.main()
