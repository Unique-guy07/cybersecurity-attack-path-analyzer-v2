"""M8 domain pipeline integration tests."""

from __future__ import annotations

import json
import unittest

from src.attack_path_analyzer import (
    ProjectionGranularity,
    AttackTransition,
    canonical_json,
    load_assessment_bundle,
    load_assessment_bundle_json,
    render_json_report,
    run_security_assessment_bundle_pipeline,
    run_security_assessment_pipeline,
)
from tests.test_graph_projection import GraphProjectionBaseTest


class PipelineM8IntegrationTests(GraphProjectionBaseTest):
    def _records(self):
        return dict(
            assets=[
                self.asset_host1,
                self.asset_host2,
                self.asset_svc1,
                self.asset_svc2,
                self.asset_svc3,
            ],
            hosts=[self.host1, self.host2],
            services=[self.service1, self.service2, self.service3],
            observations=[self.observation1],
            evidence=[self.evidence1],
            findings=[self.finding1],
        )

    def test_pipeline_builds_both_graphs_and_serializes_versions(self) -> None:
        result = run_security_assessment_pipeline(
            self.assessment,
            **self._records(),
            granularity=ProjectionGranularity.HOST,
            input_schema_version="1.1",
            report_schema_version="2.0",
        )
        self.assertEqual(result.projection.graph.vertex_count, 2)
        self.assertEqual(result.multigraph.vertex_count, 2)
        self.assertEqual(result.serialized["input_schema_version"], "1.1")
        self.assertEqual(result.serialized["report_schema_version"], "2.0")
        self.assertEqual(
            result.report.security_metadata["schema_lineage"]["input_schema_version"],
            "1.1",
        )
        self.assertEqual(
            result.report.security_metadata["transitions"],
            (),
        )
        self.assertIn("security_metadata", json.loads(render_json_report(result.report)))

    def test_canonical_bundle_loads_through_pipeline(self) -> None:
        original = run_security_assessment_pipeline(
            self.assessment,
            **self._records(),
            input_schema_version="1.1",
            report_schema_version="2.0",
        )
        loaded = load_assessment_bundle(original.serialized)
        self.assertEqual(loaded["input_schema_version"], "1.1")
        result = run_security_assessment_bundle_pipeline(original.serialized)
        self.assertEqual(result.projection.graph.vertex_count, 2)
        self.assertEqual(
            canonical_json(result.serialized),
            canonical_json(original.serialized),
        )

    def test_canonical_json_loader_is_pipeline_consumable(self) -> None:
        transition = AttackTransition(
            transition_id="00000000-0000-4000-8000-000000000080",
            assessment_id=self.assessment.record_id,
            source_asset_id=self.asset_host1.record_id,
            target_asset_id=self.asset_host2.record_id,
            label="host transition",
            finding_ids=(self.finding1.finding_id,),
            evidence_ids=(self.evidence1.evidence_id,),
        )
        original = run_security_assessment_pipeline(
            self.assessment,
            **self._records(),
            transitions=[transition],
            input_schema_version="1.1",
            report_schema_version="2.0",
        )
        loaded = load_assessment_bundle_json(canonical_json(original.serialized))
        result = run_security_assessment_bundle_pipeline(loaded)
        self.assertEqual(loaded.serialization_schema_version, "1.0")
        self.assertEqual(loaded.input_schema_version, "1.1")
        self.assertEqual(loaded.domain_schema_version, "1.0")
        self.assertEqual(loaded.report_schema_version, "2.0")
        self.assertEqual(result.projection.get_transition(transition.transition_id), transition)
        self.assertEqual(
            result.report.security_metadata["schema_lineage"]["report_schema_version"],
            "2.0",
        )
        self.assertEqual(
            result.report.security_metadata["transitions"][0]["finding_ids"],
            (self.finding1.finding_id,),
        )

    def test_canonical_json_loader_rejects_invalid_json(self) -> None:
        with self.assertRaises(ValueError):
            load_assessment_bundle_json("{not-json")

    def test_invalid_canonical_bundle_version_is_rejected(self) -> None:
        original = run_security_assessment_pipeline(
            self.assessment,
            **self._records(),
        )
        invalid = dict(original.serialized)
        invalid["input_schema_version"] = "9.0"
        with self.assertRaises(ValueError):
            load_assessment_bundle(invalid)

    def test_pipeline_rejects_invalid_relationships(self) -> None:
        with self.assertRaises(ValueError):
            run_security_assessment_pipeline(
                self.assessment,
                assets=[self.asset_host1],
                hosts=[self.host2],
            )


if __name__ == "__main__":
    unittest.main()
