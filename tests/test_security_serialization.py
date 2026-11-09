"""Canonical M8 security serialization tests."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest

from src.attack_path_analyzer import (
    Assessment,
    Asset,
    canonical_json,
    deserialize_assessment_bundle,
    serialize_assessment_bundle,
    serialize_entity,
)


ASM = "00000000-0000-4000-8000-000000000001"
ASSET = "00000000-0000-4000-8000-000000000002"


class SecuritySerializationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assessment = Assessment(
            ASM,
            "Assessment",
            ("10.0.0.0/24",),
            "operator",
            datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        self.asset = Asset(ASSET, ASM, "subnetwork", "DMZ")

    def test_entity_serialization_is_deterministic_and_enum_safe(self) -> None:
        first = serialize_entity(self.assessment)
        second = serialize_entity(self.assessment)
        self.assertEqual(canonical_json(first), canonical_json(second))
        self.assertTrue(canonical_json(first).startswith('{"authorization_scope"'))
        self.assertEqual(first["created_at"], "2026-01-01T00:00:00.000000Z")

    def test_bundle_round_trip_and_independent_versions(self) -> None:
        bundle = serialize_assessment_bundle(
            self.assessment,
            assets=[self.asset],
            input_schema_version="1.1",
            report_schema_version="2.0",
        )
        self.assertEqual(bundle["input_schema_version"], "1.1")
        self.assertEqual(bundle["domain_schema_version"], "1.0")
        self.assertEqual(bundle["report_schema_version"], "2.0")
        restored = deserialize_assessment_bundle(bundle)
        self.assertEqual(restored[0], self.assessment)
        self.assertEqual(restored[1], (self.asset,))

    def test_naive_datetime_and_unsafe_mapping_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            Assessment(
                ASM,
                "Assessment",
                ("scope",),
                "operator",
                datetime(2026, 1, 1),
            )
        with self.assertRaises(ValueError):
            canonical_json({"password": "do-not-serialize"})


if __name__ == "__main__":
    unittest.main()
