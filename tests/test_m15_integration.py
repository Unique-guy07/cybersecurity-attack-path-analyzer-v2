from datetime import datetime, timezone
from dataclasses import replace
import unittest
from uuid import uuid4

from attack_path_analyzer import (
    Assessment,
    DiscoveredHost,
    DiscoveryBundle,
    RawScanArtifact,
    synthesize_discovery_bundle,
)
from attack_path_analyzer.app import (
    AssessmentMode,
    AssessmentOrchestrator,
    BundleMerger,
    DataOrigin,
    JobStatus,
    LiveCollectionDisabledError,
    RiskScoringRunner,
)
from attack_path_analyzer.app.bundle_merger import BundleMergeError
from attack_path_analyzer.host_assessment import run_host_assessment
from attack_path_analyzer.security_serialization import serialize_assessment_bundle
from attack_path_analyzer.pipeline import run_security_assessment_bundle_pipeline


class M15TestCase(unittest.TestCase):
    def assessment(self):
        return Assessment(
            record_id=str(uuid4()), name="M15 test", authorization_scope=("192.0.2.0/24",),
            operator="test", created_at=datetime.now(timezone.utc),
        )

    def discovery_bundle(self, assessment):
        artifact = RawScanArtifact(b"fixture", (DiscoveredHost(("192.0.2.10",), "responsive"),), source="uploaded")
        return synthesize_discovery_bundle(
            assessment, artifact.hosts, artifacts=(artifact,), provenance_source="uploaded",
            collected_at=datetime.now(timezone.utc),
        )


class BundleMergerTests(M15TestCase):
    def test_merges_discovery_and_host_outputs_without_losing_evidence(self):
        assessment = self.assessment()
        discovery = self.discovery_bundle(assessment)
        host = run_host_assessment(assessment, fixture="tests/fixtures/host_windows_minimal.json")
        merged = BundleMerger().merge(discovery, host.bundle)
        self.assertEqual(merged.assessment.record_id, assessment.record_id)
        self.assertEqual(len(merged.evidence), len(discovery.evidence) + len(host.bundle.evidence))
        self.assertIn("uploaded", {item.provenance_source for item in merged.observations})
        self.assertTrue(all(item.assessment_id == assessment.record_id for item in merged.assets))

    def test_rejects_cross_assessment_and_conflicting_duplicate_records(self):
        first = self.discovery_bundle(self.assessment())
        second = self.discovery_bundle(self.assessment())
        with self.assertRaises(BundleMergeError):
            BundleMerger().merge(first, second)

        duplicate = BundleMerger().merge(first, first)
        self.assertEqual(len(duplicate.observations), len(first.observations))
        conflicting_observation = replace(
            first.observations[0], provenance_source="different-source"
        )
        conflicting = DiscoveryBundle(
            assessment=first.assessment, assets=first.assets, hosts=first.hosts,
            services=first.services, observations=(conflicting_observation,),
            evidence=first.evidence,
        )
        with self.assertRaises(BundleMergeError):
            BundleMerger().merge(first, conflicting)


class RiskRunnerTests(M15TestCase):
    def test_empty_bundle_is_scored_by_m13_wrapper_without_fabrication(self):
        assessment = self.assessment()
        bundle = self.discovery_bundle(assessment)
        canonical = serialize_assessment_bundle(
            bundle.assessment, assets=bundle.assets, hosts=bundle.hosts,
            services=bundle.services, observations=bundle.observations, evidence=bundle.evidence,
        )
        from attack_path_analyzer.security_serialization import load_assessment_bundle
        loaded = load_assessment_bundle(canonical)
        projection = run_security_assessment_bundle_pipeline(loaded).projection
        result = RiskScoringRunner().run(loaded, projection, ())
        self.assertEqual(result.finding_scores, ())
        self.assertEqual(result.path_scores, ())
        self.assertEqual(result.accepted, ())
        self.assertEqual(result.potential_unverified, ())


class OrchestratorTests(M15TestCase):
    def test_legacy_network_mode_stays_legacy(self):
        result = AssessmentOrchestrator().run("legacy_network", "examples/enterprise_network.json")
        self.assertEqual(result.mode, AssessmentMode.LEGACY_NETWORK)
        self.assertEqual(result.assessment.status, JobStatus.COMPLETED)
        self.assertIsNone(result.bundle)
        self.assertEqual(result.report.verification_status, "not_verified")

    def test_security_mode_runs_uploaded_nmap_with_provenance(self):
        assessment = self.assessment()
        result = AssessmentOrchestrator().run(
            "security_assessment",
            {
                "assessment": assessment,
                "nmap_xml": "tests/fixtures/nmap_sample_dmz.xml",
                "scope": {"included": ["192.0.2.0/24"]},
                "targets": ["192.0.2.10"],
                "run_remediation": False,
            },
        )
        self.assertEqual(result.mode, AssessmentMode.SECURITY_ASSESSMENT)
        self.assertEqual(result.assessment.status, JobStatus.COMPLETED)
        self.assertEqual(result.assessment.data_origin, DataOrigin.UPLOADED)
        self.assertTrue(result.bundle.hosts)
        self.assertTrue(all(item.provenance_source == "uploaded" for item in result.bundle.observations))

    def test_simulated_fixture_is_marked_simulated(self):
        assessment = self.assessment()
        result = AssessmentOrchestrator().run(
            "security_assessment",
            {"assessment": assessment, "host_fixture": "tests/fixtures/host_windows_minimal.json", "run_remediation": False},
        )
        self.assertEqual(result.assessment.data_origin, DataOrigin.SIMULATED)

    def test_live_collection_is_disabled_before_adapter_execution(self):
        assessment = self.assessment()
        with self.assertRaises(LiveCollectionDisabledError):
            AssessmentOrchestrator().run(
                "security_assessment",
                {"assessment": assessment, "live_collection": True},
            )

    def test_legacy_input_cannot_be_routed_to_security_pipeline(self):
        with self.assertRaises(Exception):
            AssessmentOrchestrator().run(
                "security_assessment", {"bundle_json": {"schema_version": "1.0", "nodes": [], "edges": []}}
            )

    def test_localhost_nmap_with_real_sqlite_cache_vs_unavailable_intelligence(self):
        import os
        import tempfile
        from attack_path_analyzer.risk_scoring import CoverageStatus
        from attack_path_analyzer.vulnerability import (
            OfflineNvdFixtureProvider,
            SqliteVulnerabilityCache,
            VulnerabilityConfig,
        )

        # 1. Without a configured vulnerability source, localhost_scan.xml yields 0 findings,
        #    explicit intelligence-unavailable warning, and assessment_incomplete (never assessed_clean).
        no_source = AssessmentOrchestrator().run(
            "security_assessment",
            {
                "assessment": self.assessment(),
                "nmap_xml": "localhost_scan.xml",
                "scope": {"included": ["127.0.0.1/32"]},
                "targets": ["127.0.0.1"],
                "run_remediation": False,
            },
        )
        self.assertEqual(no_source.bundle.findings, ())
        self.assertTrue(any("unavailable" in w.lower() for w in no_source.warnings))
        self.assertEqual(no_source.risk_result.summary.coverage_counts, {"assessment_incomplete": 5})

        # 2. With a real populated SQLite cache and completed Nmap XML, non-vulnerable services are assessed_clean.
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = os.path.join(tmp_dir, "vuln_cache.db")
            cache = SqliteVulnerabilityCache(db_path)
            cache.open()
            try:
                for rec in OfflineNvdFixtureProvider("tests/fixtures/vulnerability/nvd_sample.json").get_cves_by_query().records:
                    cache.store_record(rec)
            finally:
                cache.close()

            with_cache = AssessmentOrchestrator().run(
                "security_assessment",
                {
                    "assessment": self.assessment(),
                    "nmap_xml": "localhost_scan.xml",
                    "scope": {"included": ["127.0.0.1/32"]},
                    "targets": ["127.0.0.1"],
                    "vulnerability_config": VulnerabilityConfig(cache_path=db_path),
                    "run_remediation": False,
                },
            )
            self.assertEqual(with_cache.bundle.findings, ())
            self.assertEqual(with_cache.risk_result.summary.coverage_counts, {CoverageStatus.ASSESSED_CLEAN.value: 5})


if __name__ == "__main__":
    unittest.main()
