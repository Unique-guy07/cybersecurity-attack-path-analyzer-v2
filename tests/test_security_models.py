"""Unit tests for Milestone 8 domain vocabulary, enumerations, and core security models."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import unittest
import uuid

from src.attack_path_analyzer import (
    ALLOWED_ASSESSMENT_STATUSES,
    ALLOWED_ASSET_TYPES,
    ALLOWED_CRITICALITIES,
    ALLOWED_FINDING_TYPES,
    ALLOWED_PLATFORM_FAMILIES,
    ALLOWED_PROTOCOLS,
    ALLOWED_RETENTION_CLASSES,
    ALLOWED_SEVERITIES,
    Assessment,
    Asset,
    AuthenticationMode,
    ConfidenceLevel,
    DEFAULT_ASSESSMENT_STATUS,
    DEFAULT_CRITICALITY,
    DEFAULT_FINDING_TYPE,
    DEFAULT_RETENTION_CLASS,
    DEFAULT_SEVERITY,
    Evidence,
    EvidenceType,
    Finding,
    FrozenDict,
    Host,
    MAX_EXCERPT_LENGTH,
    Observation,
    PROHIBITED_SECRET_PATTERNS,
    SecurityRecord,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
    validate_security_records,
)

# Standard deterministic UUIDv4 fixtures for testing
ASM_ID = "00000000-0000-4000-8000-000000000001"
ASM_ID_2 = "00000000-0000-4000-8000-000000000002"
AST_HOST_ID = "00000000-0000-4000-8000-000000000010"
AST_SVC1_ID = "00000000-0000-4000-8000-000000000011"
AST_SVC2_ID = "00000000-0000-4000-8000-000000000012"
AST_SVC3_ID = "00000000-0000-4000-8000-000000000013"
HOST_ID = "00000000-0000-4000-8000-000000000020"
HOST_ID_2 = "00000000-0000-4000-8000-000000000021"
SVC1_ID = "00000000-0000-4000-8000-000000000030"
SVC2_ID = "00000000-0000-4000-8000-000000000031"
SVC3_ID = "00000000-0000-4000-8000-000000000032"
OBS1_ID = "00000000-0000-4000-8000-000000000040"
OBS2_ID = "00000000-0000-4000-8000-000000000041"
OBS3_ID = "00000000-0000-4000-8000-000000000042"
OBS4_ID = "00000000-0000-4000-8000-000000000043"
OBS5_ID = "00000000-0000-4000-8000-000000000044"
EV1_ID = "00000000-0000-4000-8000-000000000050"
EV2_ID = "00000000-0000-4000-8000-000000000051"
EV3_ID = "00000000-0000-4000-8000-000000000052"
FND1_ID = "00000000-0000-4000-8000-000000000060"
FND2_ID = "00000000-0000-4000-8000-000000000061"
FND3_ID = "00000000-0000-4000-8000-000000000062"
DIGEST_1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
DIGEST_2 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


class SecurityEnumTests(unittest.TestCase):
    """Test suite verifying the five Milestone 8.1 security domain enumerations."""

    def test_evidence_type_exact_members_and_values(self) -> None:
        """EvidenceType must contain exactly OBSERVED, INFERRED, MODELED with correct values."""
        expected = {
            "OBSERVED": "observed",
            "INFERRED": "inferred",
            "MODELED": "modeled",
        }
        self.assertEqual(len(EvidenceType), len(expected))
        self.assertEqual(tuple(m.name for m in EvidenceType), ("OBSERVED", "INFERRED", "MODELED"))
        for name, value in expected.items():
            member = EvidenceType[name]
            self.assertEqual(member.value, value)
            self.assertEqual(member, value)
            self.assertIsInstance(member, str)

    def test_transition_evaluation_status_exact_members_and_values(self) -> None:
        """TransitionEvaluationStatus must contain exactly the 4 required members and values."""
        expected = {
            "NOT_EVALUATED": "not_evaluated",
            "CONDITIONS_SATISFIED": "conditions_satisfied",
            "CONDITIONS_NOT_SATISFIED": "conditions_not_satisfied",
            "EVALUATION_INCOMPLETE": "evaluation_incomplete",
        }
        self.assertEqual(len(TransitionEvaluationStatus), len(expected))
        self.assertEqual(
            tuple(m.name for m in TransitionEvaluationStatus),
            (
                "NOT_EVALUATED",
                "CONDITIONS_SATISFIED",
                "CONDITIONS_NOT_SATISFIED",
                "EVALUATION_INCOMPLETE",
            ),
        )
        for name, value in expected.items():
            member = TransitionEvaluationStatus[name]
            self.assertEqual(member.value, value)
            self.assertEqual(member, value)
            self.assertIsInstance(member, str)

    def test_verification_status_exact_members_and_values(self) -> None:
        """VerificationStatus must contain exactly UNVERIFIED, VERIFIED, REJECTED with correct values."""
        expected = {
            "UNVERIFIED": "unverified",
            "VERIFIED": "verified",
            "REJECTED": "rejected",
        }
        self.assertEqual(len(VerificationStatus), len(expected))
        self.assertEqual(tuple(m.name for m in VerificationStatus), ("UNVERIFIED", "VERIFIED", "REJECTED"))
        for name, value in expected.items():
            member = VerificationStatus[name]
            self.assertEqual(member.value, value)
            self.assertEqual(member, value)
            self.assertIsInstance(member, str)

    def test_confidence_level_exact_members_and_values(self) -> None:
        """ConfidenceLevel must contain exactly LOW, MEDIUM, HIGH, UNKNOWN with correct values."""
        expected = {
            "LOW": "low",
            "MEDIUM": "medium",
            "HIGH": "high",
            "UNKNOWN": "unknown",
        }
        self.assertEqual(len(ConfidenceLevel), len(expected))
        self.assertEqual(tuple(m.name for m in ConfidenceLevel), ("LOW", "MEDIUM", "HIGH", "UNKNOWN"))
        for name, value in expected.items():
            member = ConfidenceLevel[name]
            self.assertEqual(member.value, value)
            self.assertEqual(member, value)
            self.assertIsInstance(member, str)

    def test_authentication_mode_exact_members_and_values(self) -> None:
        """AuthenticationMode must contain exactly UNAUTHENTICATED, AUTHENTICATED, UNKNOWN with correct values."""
        expected = {
            "UNAUTHENTICATED": "unauthenticated",
            "AUTHENTICATED": "authenticated",
            "UNKNOWN": "unknown",
        }
        self.assertEqual(len(AuthenticationMode), len(expected))
        self.assertEqual(
            tuple(m.name for m in AuthenticationMode),
            ("UNAUTHENTICATED", "AUTHENTICATED", "UNKNOWN"),
        )
        for name, value in expected.items():
            member = AuthenticationMode[name]
            self.assertEqual(member.value, value)
            self.assertEqual(member, value)
            self.assertIsInstance(member, str)

    def test_valid_string_construction(self) -> None:
        """Table-driven test verifying valid string values instantiate correct enum instances."""
        test_cases = [
            (EvidenceType, "observed", EvidenceType.OBSERVED),
            (EvidenceType, "inferred", EvidenceType.INFERRED),
            (EvidenceType, "modeled", EvidenceType.MODELED),
            (TransitionEvaluationStatus, "not_evaluated", TransitionEvaluationStatus.NOT_EVALUATED),
            (TransitionEvaluationStatus, "conditions_satisfied", TransitionEvaluationStatus.CONDITIONS_SATISFIED),
            (TransitionEvaluationStatus, "conditions_not_satisfied", TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED),
            (TransitionEvaluationStatus, "evaluation_incomplete", TransitionEvaluationStatus.EVALUATION_INCOMPLETE),
            (VerificationStatus, "unverified", VerificationStatus.UNVERIFIED),
            (VerificationStatus, "verified", VerificationStatus.VERIFIED),
            (VerificationStatus, "rejected", VerificationStatus.REJECTED),
            (ConfidenceLevel, "low", ConfidenceLevel.LOW),
            (ConfidenceLevel, "medium", ConfidenceLevel.MEDIUM),
            (ConfidenceLevel, "high", ConfidenceLevel.HIGH),
            (ConfidenceLevel, "unknown", ConfidenceLevel.UNKNOWN),
            (AuthenticationMode, "unauthenticated", AuthenticationMode.UNAUTHENTICATED),
            (AuthenticationMode, "authenticated", AuthenticationMode.AUTHENTICATED),
            (AuthenticationMode, "unknown", AuthenticationMode.UNKNOWN),
        ]
        for enum_cls, raw_val, expected_member in test_cases:
            with self.subTest(enum=enum_cls.__name__, value=raw_val):
                instance = enum_cls(raw_val)
                self.assertIs(instance, expected_member)
                self.assertEqual(instance, raw_val)
                self.assertEqual(instance.value, raw_val)

    def test_invalid_string_construction_raises_value_error(self) -> None:
        """Table-driven test verifying invalid string values raise ValueError upon enum instantiation."""
        enums = [
            EvidenceType,
            TransitionEvaluationStatus,
            VerificationStatus,
            ConfidenceLevel,
            AuthenticationMode,
        ]
        invalid_inputs = [
            "",
            "   ",
            "INVALID",
            "Observed",
            "VERIFIED",
            "unknown_status",
            "123",
            "None",
        ]
        for enum_cls in enums:
            for invalid_val in invalid_inputs:
                with self.subTest(enum=enum_cls.__name__, invalid=invalid_val):
                    with self.assertRaises(ValueError):
                        enum_cls(invalid_val)

    def test_iteration_order_matches_declaration(self) -> None:
        """Enum iteration must return members strictly in their declaration order."""
        self.assertEqual(
            list(EvidenceType),
            [EvidenceType.OBSERVED, EvidenceType.INFERRED, EvidenceType.MODELED],
        )
        self.assertEqual(
            list(TransitionEvaluationStatus),
            [
                TransitionEvaluationStatus.NOT_EVALUATED,
                TransitionEvaluationStatus.CONDITIONS_SATISFIED,
                TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
                TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
            ],
        )
        self.assertEqual(
            list(VerificationStatus),
            [VerificationStatus.UNVERIFIED, VerificationStatus.VERIFIED, VerificationStatus.REJECTED],
        )
        self.assertEqual(
            list(ConfidenceLevel),
            [ConfidenceLevel.LOW, ConfidenceLevel.MEDIUM, ConfidenceLevel.HIGH, ConfidenceLevel.UNKNOWN],
        )
        self.assertEqual(
            list(AuthenticationMode),
            [AuthenticationMode.UNAUTHENTICATED, AuthenticationMode.AUTHENTICATED, AuthenticationMode.UNKNOWN],
        )

    def test_string_interoperability_and_hashing(self) -> None:
        """Enum members must be hashable, comparable with str, and usable in set/dict keys."""
        member = EvidenceType.OBSERVED
        self.assertEqual(member, "observed")
        self.assertEqual(member.value, "observed")
        self.assertNotEqual(member, "inferred")
        self.assertTrue(member.startswith("obs"))
        self.assertEqual(f"type: {member.value}", "type: observed")

        status_map = {VerificationStatus.VERIFIED: "confirmed"}
        self.assertEqual(status_map[VerificationStatus.VERIFIED], "confirmed")
        self.assertIn(VerificationStatus.VERIFIED, status_map)

    def test_enum_immutability(self) -> None:
        """Enum instances must not allow dynamic attribute modification."""
        with self.assertRaises(AttributeError):
            EvidenceType.OBSERVED.value = "mutated"  # type: ignore[misc]

    def test_orthogonal_status_dimensions_independence(self) -> None:
        """Verify that the five security enums represent independent semantic dimensions."""
        self.assertIsNot(ConfidenceLevel.HIGH, VerificationStatus.VERIFIED)
        self.assertNotEqual(ConfidenceLevel.HIGH, VerificationStatus.VERIFIED)

        self.assertIsNot(TransitionEvaluationStatus.CONDITIONS_SATISFIED, VerificationStatus.VERIFIED)
        self.assertNotEqual(TransitionEvaluationStatus.CONDITIONS_SATISFIED, VerificationStatus.VERIFIED)

        self.assertEqual(ConfidenceLevel.UNKNOWN, AuthenticationMode.UNKNOWN)
        self.assertEqual(ConfidenceLevel.UNKNOWN.value, AuthenticationMode.UNKNOWN.value)
        self.assertIsNot(ConfidenceLevel.UNKNOWN, AuthenticationMode.UNKNOWN)
        self.assertIsInstance(ConfidenceLevel.UNKNOWN, ConfidenceLevel)
        self.assertIsInstance(AuthenticationMode.UNKNOWN, AuthenticationMode)
        self.assertNotIsInstance(ConfidenceLevel.UNKNOWN, AuthenticationMode)
        self.assertNotIsInstance(AuthenticationMode.UNKNOWN, ConfidenceLevel)

    def test_public_package_exports(self) -> None:
        """All domain enums, entities, and constants through M8.3 must be cleanly exported."""
        import src.attack_path_analyzer as pkg

        expected_exports = (
            "ALLOWED_ASSESSMENT_STATUSES",
            "ALLOWED_ASSET_TYPES",
            "ALLOWED_CRITICALITIES",
            "ALLOWED_FINDING_TYPES",
            "ALLOWED_PLATFORM_FAMILIES",
            "ALLOWED_PROTOCOLS",
            "ALLOWED_RETENTION_CLASSES",
            "ALLOWED_SEVERITIES",
            "Assessment",
            "Asset",
            "AuthenticationMode",
            "ConfidenceLevel",
            "DEFAULT_ASSESSMENT_STATUS",
            "DEFAULT_CRITICALITY",
            "DEFAULT_FINDING_TYPE",
            "DEFAULT_RETENTION_CLASS",
            "DEFAULT_SEVERITY",
            "Evidence",
            "EvidenceType",
            "Finding",
            "FrozenDict",
            "Host",
            "MAX_EXCERPT_LENGTH",
            "Observation",
            "PROHIBITED_SECRET_PATTERNS",
            "SecurityRecord",
            "Service",
            "TransitionEvaluationStatus",
            "VerificationStatus",
            "validate_security_records",
        )
        for item_name in expected_exports:
            self.assertTrue(hasattr(pkg, item_name), f"Missing public export: {item_name}")
            self.assertIn(item_name, pkg.__all__, f"{item_name} not in pkg.__all__")


class UUIDValidationTests(unittest.TestCase):
    """Test suite verifying UUIDv4 enforcement across all entity IDs and foreign keys."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_valid_uuid4_accepted_case_insensitive(self) -> None:
        """Valid lowercase and uppercase UUIDv4 strings are accepted."""
        v4_lower = str(uuid.uuid4())
        asm_lower = Assessment(v4_lower, "Audit", ("corp.local",), "alice", self.now)
        self.assertEqual(asm_lower.record_id, v4_lower)

        v4_upper = str(uuid.uuid4()).upper()
        asm_upper = Assessment(v4_upper, "Audit", ("corp.local",), "alice", self.now)
        self.assertEqual(asm_upper.record_id, v4_upper)

    def test_malformed_uuid_strings_raise_value_error(self) -> None:
        """Malformed strings that cannot be parsed as UUIDs raise ValueError."""
        for malformed in ("not-a-uuid", "123", "00000000-0000-0000-0000-00000000000z"):
            with self.subTest(uuid_str=malformed):
                with self.assertRaises(ValueError):
                    Assessment(malformed, "Audit", ("corp.local",), "alice", self.now)

    def test_wrong_uuid_versions_raise_value_error(self) -> None:
        """UUID versions other than version 4 (e.g. v1, v5) raise ValueError."""
        v1_uuid = str(uuid.uuid1())
        with self.assertRaises(ValueError) as ctx:
            Assessment(v1_uuid, "Audit", ("corp.local",), "alice", self.now)
        self.assertIn("version 4", str(ctx.exception))

        v5_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, "example.com"))
        with self.assertRaises(ValueError) as ctx:
            Assessment(v5_uuid, "Audit", ("corp.local",), "alice", self.now)
        self.assertIn("version 4", str(ctx.exception))

    def test_nil_uuid_raises_value_error(self) -> None:
        """Nil UUID (all zeros) has no version and must be rejected with ValueError."""
        nil_uuid = "00000000-0000-0000-0000-000000000000"
        with self.assertRaises(ValueError) as ctx:
            Assessment(nil_uuid, "Audit", ("corp.local",), "alice", self.now)
        self.assertIn("version 4", str(ctx.exception))

    def test_unhyphenated_hex_raises_value_error(self) -> None:
        """32-character hexadecimal UUIDs lacking standard hyphens must raise ValueError."""
        unhyphenated = ASM_ID.replace("-", "")
        with self.assertRaises(ValueError) as ctx:
            Assessment(unhyphenated, "Audit", ("corp.local",), "alice", self.now)
        self.assertIn("hyphenated", str(ctx.exception))

    def test_uuid_surrounding_whitespace_raises_value_error(self) -> None:
        """UUID strings with leading or trailing whitespace must raise ValueError."""
        with self.assertRaises(ValueError):
            Assessment(" " + ASM_ID, "Audit", ("corp.local",), "alice", self.now)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID + " ", "Audit", ("corp.local",), "alice", self.now)

    def test_non_string_id_raises_type_error(self) -> None:
        """Non-string ID arguments must raise TypeError."""
        for non_str in (123, None, [ASM_ID], uuid.UUID(ASM_ID)):
            with self.subTest(val=type(non_str).__name__):
                with self.assertRaises(TypeError):
                    Assessment(non_str, "Audit", ("corp.local",), "alice", self.now)  # type: ignore[arg-type]

    def test_all_entity_ids_and_foreign_keys_validate_uuid4(self) -> None:
        """Every entity ID and foreign key field must strictly validate UUIDv4."""
        bad_id = "not-a-uuid"

        # Asset record_id & assessment_id
        with self.assertRaises(ValueError):
            Asset(bad_id, ASM_ID, "host", "Host")
        with self.assertRaises(ValueError):
            Asset(AST_HOST_ID, bad_id, "host", "Host")

        # Host record_id, assessment_id & asset_id
        with self.assertRaises(ValueError):
            Host(bad_id, ASM_ID, AST_HOST_ID, "srv1")
        with self.assertRaises(ValueError):
            Host(HOST_ID, bad_id, AST_HOST_ID, "srv1")
        with self.assertRaises(ValueError):
            Host(HOST_ID, ASM_ID, bad_id, "srv1")

        # Service record_id, assessment_id, asset_id & host_id
        with self.assertRaises(ValueError):
            Service(bad_id, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError):
            Service(SVC1_ID, bad_id, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, bad_id, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, bad_id, "ssh", "tcp", 22)

        # Observation observation_id, assessment_id, asset_id & evidence_ids
        with self.assertRaises(ValueError):
            Observation(bad_id, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN)
        with self.assertRaises(ValueError):
            Observation(OBS1_ID, bad_id, AST_HOST_ID, "type", "val", "src", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN)
        with self.assertRaises(ValueError):
            Observation(OBS1_ID, ASM_ID, bad_id, "type", "val", "src", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN)
        with self.assertRaises(ValueError):
            Observation(OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                        evidence_ids=(bad_id,))


class NestedImmutabilityTests(unittest.TestCase):
    """Test suite verifying nested immutability and defensive copying for config and observed_value."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_assessment_config_defensive_copy_protects_input_dict(self) -> None:
        """Mutating the original input dict does not affect stored Assessment.config."""
        original_config = {
            "scanner": "offline_v2",
            "options": {"depth": 3, "timeout": 30},
            "targets": ["10.0.0.1", "10.0.0.2"],
        }
        asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now, config=original_config)

        # Mutate the original dictionary and its nested structures
        original_config["scanner"] = "mutated"
        original_config["options"]["depth"] = 999
        original_config["targets"].append("10.0.0.3")

        # Stored entity remains unchanged
        self.assertEqual(asm.config["scanner"], "offline_v2")
        self.assertEqual(asm.config["options"]["depth"], 3)
        self.assertEqual(asm.config["targets"], ("10.0.0.1", "10.0.0.2"))

    def test_assessment_config_direct_mutation_raises_type_error(self) -> None:
        """Direct mutation attempts on Assessment.config raise TypeError."""
        asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now, config={"key": "val"})

        with self.assertRaises(TypeError):
            asm.config["key"] = "new"  # type: ignore[index]
        with self.assertRaises(TypeError):
            del asm.config["key"]  # type: ignore[attr-defined]
        with self.assertRaises(TypeError):
            asm.config.clear()
        with self.assertRaises(TypeError):
            asm.config.pop("key")
        with self.assertRaises(TypeError):
            asm.config.update({"new_key": 1})
        with self.assertRaises(TypeError):
            asm.config |= {"new_key": 2}  # type: ignore[operator]
        with self.assertRaises(TypeError):
            asm.config.setdefault("new_key", 3)

    def test_assessment_config_nested_mutation_blocked(self) -> None:
        """Nested structures within Assessment.config cannot be mutated."""
        asm = Assessment(
            ASM_ID, "Audit", ("corp.local",), "alice", self.now,
            config={"nested": {"count": 10}, "list": [1, 2, 3]},
        )
        self.assertIsInstance(asm.config["nested"], FrozenDict)
        self.assertIsInstance(asm.config["list"], tuple)

        with self.assertRaises(TypeError):
            asm.config["nested"]["count"] = 20  # type: ignore[index]
        with self.assertRaises((AttributeError, TypeError)):
            asm.config["list"].append(4)  # type: ignore[attr-defined]

    def test_assessment_config_json_serializable(self) -> None:
        """Assessment.config can be directly serialized to JSON via standard json.dumps."""
        config_data = {"tool": "nmap", "flags": ["-sV", "-p22"], "meta": {"safe": True}}
        asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now, config=config_data)
        serialized = json.dumps({"config": asm.config})
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized["config"]["tool"], "nmap")
        self.assertEqual(deserialized["config"]["flags"], ["-sV", "-p22"])
        self.assertTrue(deserialized["config"]["meta"]["safe"])

    def test_assessment_hashable_with_config(self) -> None:
        """Assessment instances with config mappings are hashable."""
        asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now, config={"depth": 5})
        self.assertIsInstance(hash(asm), int)

    def test_observation_observed_value_defensive_copy_protects_input(self) -> None:
        """Mutating the original input does not affect stored Observation.observed_value."""
        input_dict = {
            "open_ports": [22, 80, 443],
            "fingerprint": {"service": "ssh", "version": "OpenSSH 8.9"},
        }
        obs = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "port_scan", input_dict, "collector", self.now,
            AuthenticationMode.UNAUTHENTICATED, ConfidenceLevel.HIGH,
        )

        input_dict["open_ports"].append(8080)
        input_dict["fingerprint"]["version"] = "mutated"

        self.assertEqual(obs.observed_value["open_ports"], (22, 80, 443))
        self.assertEqual(obs.observed_value["fingerprint"]["version"], "OpenSSH 8.9")

    def test_observation_observed_value_direct_mutation_raises_type_error(self) -> None:
        """Direct mutation attempts on Observation.observed_value raise TypeError or AttributeError."""
        obs_dict = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "type", {"key": "val"}, "collector", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        with self.assertRaises(TypeError):
            obs_dict.observed_value["key"] = "new"  # type: ignore[index]
        with self.assertRaises(TypeError):
            obs_dict.observed_value.clear()

        obs_list = Observation(
            OBS2_ID, ASM_ID, AST_HOST_ID, "type", [1, 2, 3], "collector", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        with self.assertRaises((AttributeError, TypeError)):
            obs_list.observed_value.append(4)  # type: ignore[attr-defined]

    def test_observation_observed_value_nested_mutation_blocked(self) -> None:
        """Deeply nested structures in Observation.observed_value are protected at all levels."""
        val = {
            "level1": {
                "level2": {
                    "level3": ["immutable", "items"]
                }
            }
        }
        obs = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "type", val, "collector", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        self.assertIsInstance(obs.observed_value["level1"]["level2"], FrozenDict)
        self.assertIsInstance(obs.observed_value["level1"]["level2"]["level3"], tuple)

        with self.assertRaises(TypeError):
            obs.observed_value["level1"]["level2"]["level3"] = ("mutated",)  # type: ignore[index]

    def test_observation_observed_value_json_serializable(self) -> None:
        """Observation.observed_value can be directly serialized to JSON via standard json.dumps."""
        val = {"ports": [22, 80], "details": {"ssl": True, "score": 9.5}}
        obs = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "type", val, "collector", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        serialized = json.dumps({"payload": obs.observed_value})
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized["payload"]["ports"], [22, 80])
        self.assertTrue(deserialized["payload"]["details"]["ssl"])

    def test_observation_hashable_with_observed_value(self) -> None:
        """Observation instances are hashable even with nested observed_value structures."""
        obs = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "type", {"nested": [1, 2]}, "collector", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        self.assertIsInstance(hash(obs), int)

    def test_direct_frozendict_construction_recursively_freezes_nested_containers(self) -> None:
        """Direct construction of FrozenDict recursively freezes nested dictionaries and lists."""
        raw = {
            "outer_key": "val",
            "nested_dict": {"inner_key": "inner_val", "deeper": {"level": 3}},
            "nested_list": [1, {"in_list": True}, ["sublist", 2]],
        }
        fd = FrozenDict(raw)

        # Outer dictionary is FrozenDict
        self.assertIsInstance(fd, FrozenDict)
        self.assertEqual(fd["outer_key"], "val")

        # Nested dictionaries are FrozenDict
        self.assertIsInstance(fd["nested_dict"], FrozenDict)
        self.assertIsInstance(fd["nested_dict"]["deeper"], FrozenDict)
        self.assertEqual(fd["nested_dict"]["deeper"]["level"], 3)

        # Nested lists are converted to tuples, and their nested containers are frozen
        self.assertIsInstance(fd["nested_list"], tuple)
        self.assertEqual(fd["nested_list"][0], 1)
        self.assertIsInstance(fd["nested_list"][1], FrozenDict)
        self.assertTrue(fd["nested_list"][1]["in_list"])
        self.assertIsInstance(fd["nested_list"][2], tuple)
        self.assertEqual(fd["nested_list"][2], ("sublist", 2))

    def test_direct_frozendict_mutation_of_original_input_after_construction(self) -> None:
        """Mutating original dictionaries or lists after FrozenDict construction has no effect."""
        raw_list = ["original_item"]
        raw_dict = {"inner_list": raw_list, "inner_val": 100}
        fd = FrozenDict({"dict": raw_dict, "list": raw_list})

        # Mutate the source inputs
        raw_list.append("mutated_item")
        raw_dict["new_key"] = "extra"
        raw_dict["inner_val"] = 999

        # FrozenDict remains in its original frozen state
        self.assertEqual(fd["list"], ("original_item",))
        self.assertEqual(fd["dict"]["inner_list"], ("original_item",))
        self.assertEqual(fd["dict"]["inner_val"], 100)
        self.assertNotIn("new_key", fd["dict"])

    def test_direct_frozendict_nested_mutation_attempts_rejected(self) -> None:
        """All attempts to mutate nested values through the FrozenDict are rejected."""
        fd = FrozenDict({
            "nested": {"key": "val"},
            "list": [1, {"deep": "item"}],
        })

        # Direct mutation on root
        with self.assertRaises(TypeError):
            fd["nested"] = {}  # type: ignore[index]
        with self.assertRaises(TypeError):
            fd.clear()

        # Mutation on nested FrozenDict
        with self.assertRaises(TypeError):
            fd["nested"]["key"] = "new"  # type: ignore[index]
        with self.assertRaises(TypeError):
            del fd["nested"]["key"]  # type: ignore[attr-defined]

        # Mutation on nested tuple
        with self.assertRaises((AttributeError, TypeError)):
            fd["list"].append(2)  # type: ignore[attr-defined]

        # Mutation on FrozenDict inside nested tuple
        with self.assertRaises(TypeError):
            fd["list"][1]["deep"] = "mutated"  # type: ignore[index]

    def test_direct_frozendict_json_serialization(self) -> None:
        """Directly constructed FrozenDict with nested data serializes cleanly to JSON."""
        fd = FrozenDict({
            "service": "postgres",
            "ports": [5432],
            "config": {"ssl": True, "timeout": 30.5},
        })
        encoded = json.dumps(fd)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["service"], "postgres")
        self.assertEqual(decoded["ports"], [5432])
        self.assertTrue(decoded["config"]["ssl"])
        self.assertEqual(decoded["config"]["timeout"], 30.5)

    def test_direct_frozendict_hashability_and_equality(self) -> None:
        """Directly constructed FrozenDict supports equality with dict and computes hash."""
        raw = {"a": 1, "b": [2, 3], "c": {"d": 4}}
        fd1 = FrozenDict(raw)
        fd2 = FrozenDict(raw)

        # Equality with another FrozenDict and standard dict
        self.assertEqual(fd1, fd2)
        self.assertEqual(fd1, {"a": 1, "b": (2, 3), "c": {"d": 4}})

        # Hashability
        self.assertIsInstance(hash(fd1), int)
        self.assertEqual(hash(fd1), hash(fd2))

    def test_direct_frozendict_rejects_unsupported_json_types(self) -> None:
        """Direct FrozenDict construction rejects non-JSON types like sets and custom classes."""
        with self.assertRaises(TypeError):
            FrozenDict({"bad_set": {1, 2, 3}})
        with self.assertRaises(TypeError):
            FrozenDict({"nested": {"bad_date": datetime.now(timezone.utc)}})

    def test_direct_frozendict_rejects_invalid_keys(self) -> None:
        """Direct FrozenDict construction rejects non-string or whitespace-padded keys."""
        with self.assertRaises(TypeError):
            FrozenDict({123: "int_key"})  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            FrozenDict({" padded_key ": "val"})
        with self.assertRaises(ValueError):
            FrozenDict({"": "empty_key"})

    def test_direct_frozendict_idempotent_wrapping(self) -> None:
        """Constructing a FrozenDict from an existing FrozenDict does not cause recursion."""
        fd1 = FrozenDict({"a": {"b": [1, 2]}})
        fd2 = FrozenDict(fd1)
        self.assertEqual(fd1, fd2)
        self.assertIs(fd1.copy(), fd1)


class JsonCompatibilityTests(unittest.TestCase):
    """Test suite verifying strict JSON compatibility enforcement for observed_value."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_valid_json_scalars_supported(self) -> None:
        """Observation supports all JSON scalar types: None, bool, int, float, str."""
        scalars = [None, True, False, 0, 42, -100, 3.14, -0.001, "simple string"]
        for scalar in scalars:
            with self.subTest(val=scalar):
                obs = Observation(
                    OBS1_ID, ASM_ID, AST_HOST_ID, "scalar", scalar, "collector", self.now,
                    AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                )
                self.assertEqual(obs.observed_value, scalar)

    def test_valid_json_containers_supported(self) -> None:
        """Observation supports JSON lists (as tuples) and objects (as FrozenDicts)."""
        containers = [
            [],
            [1, "two", False, None],
            {},
            {"key": "value", "list": [1, 2, 3]},
        ]
        for cont in containers:
            with self.subTest(cont=cont):
                obs = Observation(
                    OBS1_ID, ASM_ID, AST_HOST_ID, "container", cont, "collector", self.now,
                    AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                )
                self.assertIsNotNone(obs)

    def test_unsupported_python_types_rejected(self) -> None:
        """Non-JSON types (set, frozenset, datetime, bytes, custom objects) raise TypeError."""
        class CustomObj:
            pass

        unsupported = [
            {1, 2, 3},
            frozenset([1, 2]),
            datetime.now(timezone.utc),
            CustomObj(),
            b"raw bytes",
        ]
        for bad_val in unsupported:
            with self.subTest(bad_type=type(bad_val).__name__):
                with self.assertRaises(TypeError):
                    Observation(
                        OBS1_ID, ASM_ID, AST_HOST_ID, "type", bad_val, "collector", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                    )

    def test_non_finite_floats_rejected(self) -> None:
        """Non-finite floating point values (NaN, Inf, -Inf) raise ValueError."""
        for non_finite in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(val=str(non_finite)):
                with self.assertRaises(ValueError):
                    Observation(
                        OBS1_ID, ASM_ID, AST_HOST_ID, "type", non_finite, "collector", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                    )

    def test_non_string_dict_keys_rejected(self) -> None:
        """Dictionaries with non-string keys raise TypeError."""
        for bad_dict in ({1: "int_key"}, {(1, 2): "tuple_key"}, {True: "bool_key"}):
            with self.subTest(bad_dict=bad_dict):
                with self.assertRaises(TypeError):
                    Observation(
                        OBS1_ID, ASM_ID, AST_HOST_ID, "type", bad_dict, "collector", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                    )

    def test_nested_unsupported_types_rejected(self) -> None:
        """Deeply nested unsupported types are discovered and rejected with TypeError."""
        bad_nested = {
            "outer": [
                {"valid": 1},
                {"invalid": {1, 2, 3}},  # set inside list inside dict
            ]
        }
        with self.assertRaises(TypeError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", bad_nested, "collector", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )


class StringValidationTests(unittest.TestCase):
    """Test suite verifying string validation policy: rejecting surrounding whitespace and blank strings."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_leading_whitespace_rejected(self) -> None:
        """Leading whitespace in string fields raises ValueError."""
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "  Audit", ("corp.local",), "alice", self.now)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("corp.local",), " alice", self.now)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("  corp.local",), "alice", self.now)

    def test_trailing_whitespace_rejected(self) -> None:
        """Trailing whitespace in string fields raises ValueError."""
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit  ", ("corp.local",), "alice", self.now)
        with self.assertRaises(ValueError):
            Asset(AST_HOST_ID, ASM_ID, "host", "Server  ")
        with self.assertRaises(ValueError):
            Host(HOST_ID, ASM_ID, AST_HOST_ID, "srv1  ")

    def test_empty_or_whitespace_only_rejected(self) -> None:
        """Empty or whitespace-only strings raise ValueError."""
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "", ("corp.local",), "alice", self.now)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "   ", ("corp.local",), "alice", self.now)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "\t\n", ("corp.local",), "alice", self.now)

    def test_non_string_rejected(self) -> None:
        """Non-string arguments passed to string fields raise TypeError."""
        with self.assertRaises(TypeError):
            Assessment(ASM_ID, 12345, ("corp.local",), "alice", self.now)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            Asset(AST_HOST_ID, ASM_ID, "host", None)  # type: ignore[arg-type]

    def test_string_validation_across_all_entities(self) -> None:
        """Surrounding whitespace is rejected across all string fields in all entities."""
        # Service fields
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, " ssh ", "tcp", 22)
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", " tcp ", 22)
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, product=" OpenSSH ")
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, version=" 8.9 ")

        # Host fields
        with self.assertRaises(ValueError):
            Host(HOST_ID, ASM_ID, AST_HOST_ID, "srv", os_summary=" Linux ")

        # Observation fields
        with self.assertRaises(ValueError):
            Observation(OBS1_ID, ASM_ID, AST_HOST_ID, " type ", "val", "src", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN)
        with self.assertRaises(ValueError):
            Observation(OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", " src ", self.now,
                        AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN)


class CriticalitySpecificationTests(unittest.TestCase):
    """Test suite verifying resolution of Section 7.2 vs 9.5 criticality conflict."""

    def test_allowed_criticalities_canonical_values(self) -> None:
        """Canonical allowed criticalities are exactly 'low', 'medium', 'high', 'critical'."""
        self.assertEqual(ALLOWED_CRITICALITIES, frozenset({"low", "medium", "high", "critical"}))
        self.assertEqual(DEFAULT_CRITICALITY, "medium")

    def test_asset_default_criticality_is_medium(self) -> None:
        """When omitted, Asset.criticality defaults to 'medium'."""
        asset = Asset(AST_HOST_ID, ASM_ID, "host", "Server")
        self.assertEqual(asset.criticality, "medium")

    def test_normal_criticality_rejected(self) -> None:
        """The former 'normal' value from Section 9.5 is rejected in favor of canonical 'medium'."""
        with self.assertRaises(ValueError) as ctx:
            Asset(AST_HOST_ID, ASM_ID, "host", "Server", criticality="normal")
        self.assertIn("criticality must be one of", str(ctx.exception))

    def test_invalid_criticality_values_rejected(self) -> None:
        """Invalid criticality strings raise ValueError."""
        for bad_crit in ("urgent", "extreme", "none", "", "   "):
            with self.subTest(crit=bad_crit):
                with self.assertRaises(ValueError):
                    Asset(AST_HOST_ID, ASM_ID, "host", "Server", criticality=bad_crit)

    def test_explicit_allowed_criticalities_accepted(self) -> None:
        """All four canonical criticalities are accepted."""
        for crit in ("low", "medium", "high", "critical"):
            asset = Asset(AST_HOST_ID, ASM_ID, "host", "Server", criticality=crit)
            self.assertEqual(asset.criticality, crit)


class AssessmentStatusTests(unittest.TestCase):
    """Test suite verifying Assessment status policy and allowed values."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_allowed_assessment_statuses_canonical_values(self) -> None:
        """Canonical assessment statuses are planning, active, completed, archived, cancelled."""
        self.assertEqual(
            ALLOWED_ASSESSMENT_STATUSES,
            frozenset({"planning", "active", "completed", "archived", "cancelled"}),
        )
        self.assertEqual(DEFAULT_ASSESSMENT_STATUS, "active")

    def test_assessment_default_status_is_active(self) -> None:
        """When omitted, Assessment.status defaults to 'active'."""
        asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now)
        self.assertEqual(asm.status, "active")

    def test_explicit_allowed_statuses_accepted(self) -> None:
        """Each of the five allowed statuses can be set explicitly."""
        for status_val in ("planning", "active", "completed", "archived", "cancelled"):
            asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now, status=status_val)
            self.assertEqual(asm.status, status_val)

    def test_invalid_assessment_status_rejected(self) -> None:
        """Invalid assessment status values raise ValueError."""
        for bad_status in ("in_progress", "done", "closed", "unknown", "", "   "):
            with self.subTest(status=bad_status):
                with self.assertRaises(ValueError):
                    Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now, status=bad_status)


class AssessmentModelTests(unittest.TestCase):
    """Test suite verifying Assessment model instantiation and validation."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
        self.later = datetime(2026, 1, 1, 18, 0, 0, tzinfo=timezone.utc)

    def test_valid_minimal_and_full_instantiation(self) -> None:
        """Assessment can be instantiated with minimal required and full fields."""
        asm_min = Assessment(
            record_id=ASM_ID,
            name="Q1 Internal Assessment",
            authorization_scope=("10.0.0.0/24",),
            operator="alice",
            created_at=self.now,
        )
        self.assertEqual(asm_min.record_id, ASM_ID)
        self.assertEqual(asm_min.assessment_id, ASM_ID)
        self.assertEqual(asm_min.name, "Q1 Internal Assessment")
        self.assertEqual(asm_min.authorization_scope, ("10.0.0.0/24",))
        self.assertEqual(asm_min.operator, "alice")
        self.assertEqual(asm_min.created_at, self.now)
        self.assertEqual(asm_min.domain_schema_version, "1.0")
        self.assertIsNone(asm_min.completed_at)
        self.assertEqual(asm_min.status, "active")
        self.assertEqual(asm_min.config, {})

        asm_full = Assessment(
            record_id=ASM_ID_2,
            name="Q2 Cloud Audit",
            authorization_scope=("10.0.0.0/16", "192.168.1.0/24"),
            operator="bob",
            created_at=self.now,
            domain_schema_version="1.0",
            completed_at=self.later,
            status="completed",
            config={"scanner": "offline_v2", "max_depth": 5},
        )
        self.assertEqual(asm_full.completed_at, self.later)
        self.assertEqual(asm_full.status, "completed")
        self.assertEqual(asm_full.config["max_depth"], 5)

    def test_security_record_protocol_conformance(self) -> None:
        """Assessment satisfies the SecurityRecord protocol."""
        asm = Assessment(ASM_ID, "Audit", ("corp.local",), "alice", self.now)
        self.assertIsInstance(asm, SecurityRecord)
        self.assertEqual(asm.record_id, ASM_ID)
        self.assertEqual(asm.assessment_id, ASM_ID)
        self.assertEqual(asm.domain_schema_version, "1.0")

    def test_created_at_utc_validation(self) -> None:
        """created_at must be a timezone-aware UTC datetime."""
        with self.assertRaises(TypeError):
            Assessment(ASM_ID, "Audit", ("scope",), "alice", "2026-01-01T10:00:00Z")  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("scope",), "alice", datetime(2026, 1, 1, 10, 0, 0))

        ist = timezone(timedelta(hours=5, minutes=30))
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("scope",), "alice", datetime(2026, 1, 1, 10, 0, 0, tzinfo=ist))

    def test_authorization_scope_validation(self) -> None:
        """authorization_scope must be a non-empty sequence of non-empty strings."""
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", (), "alice", self.now)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", [], "alice", self.now)

        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("10.0.0.0/24", "  "), "alice", self.now)

        with self.assertRaises(TypeError):
            Assessment(ASM_ID, "Audit", (123,), "alice", self.now)  # type: ignore[arg-type]

        asm = Assessment(ASM_ID, "Audit", ["10.0.0.0/24"], "alice", self.now)
        self.assertIsInstance(asm.authorization_scope, tuple)

    def test_completed_at_ordering_and_utc_validation(self) -> None:
        """completed_at must be UTC aware and >= created_at."""
        earlier = datetime(2025, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("scope",), "alice", self.now, completed_at=earlier)

        with self.assertRaises(ValueError):
            Assessment(ASM_ID, "Audit", ("scope",), "alice", self.now, completed_at=datetime(2026, 1, 2))

        asm_same = Assessment(ASM_ID, "Audit", ("scope",), "alice", self.now, completed_at=self.now)
        self.assertEqual(asm_same.completed_at, self.now)

    def test_config_mapping_validation(self) -> None:
        """config must be a Mapping instance."""
        with self.assertRaises(TypeError):
            Assessment(ASM_ID, "Audit", ("scope",), "alice", self.now, config=["not", "a", "mapping"])  # type: ignore[arg-type]

    def test_immutability(self) -> None:
        """Assessment instance must be frozen."""
        asm = Assessment(ASM_ID, "Audit", ("scope",), "alice", self.now)
        with self.assertRaises((AttributeError, TypeError)):
            asm.name = "New Name"  # type: ignore[misc]


class AssetModelTests(unittest.TestCase):
    """Test suite verifying Asset model instantiation and validation."""

    def test_valid_instantiation(self) -> None:
        """Asset can be instantiated with valid parameters and defaults."""
        asset = Asset(
            record_id=AST_HOST_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Primary DB Server",
            criticality="critical",
            tags=("database", "pci-dss"),
        )
        self.assertEqual(asset.record_id, AST_HOST_ID)
        self.assertEqual(asset.assessment_id, ASM_ID)
        self.assertEqual(asset.asset_type, "host")
        self.assertEqual(asset.display_name, "Primary DB Server")
        self.assertEqual(asset.criticality, "critical")
        self.assertEqual(asset.domain_schema_version, "1.0")
        self.assertEqual(asset.environment, "production")
        self.assertEqual(asset.tags, ("database", "pci-dss"))

    def test_security_record_protocol_conformance(self) -> None:
        """Asset satisfies the SecurityRecord protocol."""
        asset = Asset(AST_HOST_ID, ASM_ID, "host", "Server")
        self.assertIsInstance(asset, SecurityRecord)
        self.assertEqual(asset.record_id, AST_HOST_ID)
        self.assertEqual(asset.assessment_id, ASM_ID)
        self.assertEqual(asset.domain_schema_version, "1.0")

    def test_asset_type_validation(self) -> None:
        """asset_type must be in ALLOWED_ASSET_TYPES ('host', 'service', 'subnetwork')."""
        self.assertEqual(ALLOWED_ASSET_TYPES, frozenset({"host", "service", "subnetwork"}))
        for valid_type in ALLOWED_ASSET_TYPES:
            asset = Asset(AST_HOST_ID, ASM_ID, valid_type, "Node")
            self.assertEqual(asset.asset_type, valid_type)

        for invalid_type in ("workstation", "cloud", "server", "router", ""):
            with self.subTest(invalid=invalid_type):
                with self.assertRaises(ValueError):
                    Asset(AST_HOST_ID, ASM_ID, invalid_type, "Node")

    def test_tags_normalization_and_validation(self) -> None:
        """tags must convert iterables to tuple and reject blank tags."""
        asset = Asset(AST_HOST_ID, ASM_ID, "host", "Node", tags=["web", "dmz"])
        self.assertEqual(asset.tags, ("web", "dmz"))

        with self.assertRaises(ValueError):
            Asset(AST_HOST_ID, ASM_ID, "host", "Node", tags=("valid", "   "))

    def test_immutability(self) -> None:
        """Asset instance must be frozen."""
        asset = Asset(AST_HOST_ID, ASM_ID, "host", "Node")
        with self.assertRaises((AttributeError, TypeError)):
            asset.display_name = "New Display"  # type: ignore[misc]


class HostModelTests(unittest.TestCase):
    """Test suite verifying Host model instantiation and validation."""

    def test_valid_instantiation(self) -> None:
        """Host can be instantiated with valid parameters and defaults."""
        host = Host(
            record_id=HOST_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            hostname="db-primary.corp.local",
            platform_family="linux",
            os_summary="Ubuntu 22.04 LTS",
        )
        self.assertEqual(host.record_id, HOST_ID)
        self.assertEqual(host.assessment_id, ASM_ID)
        self.assertEqual(host.asset_id, AST_HOST_ID)
        self.assertEqual(host.hostname, "db-primary.corp.local")
        self.assertEqual(host.platform_family, "linux")
        self.assertEqual(host.os_summary, "Ubuntu 22.04 LTS")
        self.assertEqual(host.domain_schema_version, "1.0")

    def test_security_record_protocol_conformance(self) -> None:
        """Host satisfies the SecurityRecord protocol."""
        host = Host(HOST_ID, ASM_ID, AST_HOST_ID, "web01")
        self.assertIsInstance(host, SecurityRecord)
        self.assertEqual(host.record_id, HOST_ID)
        self.assertEqual(host.assessment_id, ASM_ID)
        self.assertEqual(host.domain_schema_version, "1.0")

    def test_platform_family_validation(self) -> None:
        """platform_family must be in ALLOWED_PLATFORM_FAMILIES."""
        self.assertEqual(
            ALLOWED_PLATFORM_FAMILIES,
            frozenset({"windows", "linux", "macos", "embedded", "unknown"}),
        )
        for valid_family in ALLOWED_PLATFORM_FAMILIES:
            host = Host(HOST_ID, ASM_ID, AST_HOST_ID, "node", platform_family=valid_family)
            self.assertEqual(host.platform_family, valid_family)

        for invalid_family in ("ios", "android", "bsd", "solaris", ""):
            with self.subTest(invalid=invalid_family):
                with self.assertRaises(ValueError):
                    Host(HOST_ID, ASM_ID, AST_HOST_ID, "node", platform_family=invalid_family)

    def test_os_summary_validation(self) -> None:
        """os_summary can be None or a non-empty string."""
        host = Host(HOST_ID, ASM_ID, AST_HOST_ID, "node", os_summary=None)
        self.assertIsNone(host.os_summary)

        with self.assertRaises(ValueError):
            Host(HOST_ID, ASM_ID, AST_HOST_ID, "node", os_summary="   ")

    def test_immutability(self) -> None:
        """Host instance must be frozen."""
        host = Host(HOST_ID, ASM_ID, AST_HOST_ID, "srv1")
        with self.assertRaises((AttributeError, TypeError)):
            host.hostname = "srv2"  # type: ignore[misc]


class ServiceModelTests(unittest.TestCase):
    """Test suite verifying Service model instantiation and validation."""

    def test_valid_instantiation(self) -> None:
        """Service can be instantiated with valid parameters and defaults."""
        svc = Service(
            record_id=SVC1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC1_ID,
            host_id=HOST_ID,
            service_name="ssh",
            protocol="tcp",
            port_number=22,
            product="OpenSSH",
            version="8.9p1",
        )
        self.assertEqual(svc.record_id, SVC1_ID)
        self.assertEqual(svc.assessment_id, ASM_ID)
        self.assertEqual(svc.asset_id, AST_SVC1_ID)
        self.assertEqual(svc.host_id, HOST_ID)
        self.assertEqual(svc.service_name, "ssh")
        self.assertEqual(svc.protocol, "tcp")
        self.assertEqual(svc.port_number, 22)
        self.assertEqual(svc.product, "OpenSSH")
        self.assertEqual(svc.version, "8.9p1")
        self.assertEqual(svc.domain_schema_version, "1.0")

    def test_security_record_protocol_conformance(self) -> None:
        """Service satisfies the SecurityRecord protocol."""
        svc = Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22)
        self.assertIsInstance(svc, SecurityRecord)
        self.assertEqual(svc.record_id, SVC1_ID)
        self.assertEqual(svc.assessment_id, ASM_ID)
        self.assertEqual(svc.domain_schema_version, "1.0")

    def test_protocol_normalization_and_validation(self) -> None:
        """protocol must normalize uppercase TCP/UDP and reject invalid protocols."""
        self.assertEqual(ALLOWED_PROTOCOLS, frozenset({"tcp", "udp"}))
        svc_upper_tcp = Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "http", "TCP", 80)
        self.assertEqual(svc_upper_tcp.protocol, "tcp")

        svc_upper_udp = Service(SVC2_ID, ASM_ID, AST_SVC2_ID, HOST_ID, "dns", "UDP", 53)
        self.assertEqual(svc_upper_udp.protocol, "udp")

        for invalid_proto in ("icmp", "sctp", "http", "ip", ""):
            with self.subTest(proto=invalid_proto):
                with self.assertRaises(ValueError):
                    Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "svc", invalid_proto, 80)

    def test_port_number_validation(self) -> None:
        """port_number must be an integer between 1 and 65535, rejecting booleans."""
        s1 = Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "min", "tcp", 1)
        self.assertEqual(s1.port_number, 1)
        s65535 = Service(SVC2_ID, ASM_ID, AST_SVC2_ID, HOST_ID, "max", "tcp", 65535)
        self.assertEqual(s65535.port_number, 65535)

        with self.assertRaises(TypeError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", False)  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", "22")  # type: ignore[arg-type]

        for bad_port in (0, -1, -80, 65536, 100000):
            with self.subTest(port=bad_port):
                with self.assertRaises(ValueError):
                    Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", bad_port)

    def test_product_and_version_validation(self) -> None:
        """product and version can be None or non-empty strings."""
        svc = Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, product=None, version=None)
        self.assertIsNone(svc.product)
        self.assertIsNone(svc.version)

        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, product="   ")
        with self.assertRaises(ValueError):
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, version="   ")

    def test_immutability(self) -> None:
        """Service instance must be frozen."""
        svc = Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "http", "tcp", 80)
        with self.assertRaises((AttributeError, TypeError)):
            svc.port_number = 8080  # type: ignore[misc]


class ObservationModelTests(unittest.TestCase):
    """Test suite verifying Observation model instantiation and validation."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def test_valid_instantiation_with_enums(self) -> None:
        """Observation instantiates correctly with enum instances."""
        obs = Observation(
            observation_id=OBS1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            observation_type="port_scan",
            observed_value={"open_ports": [22, 80, 443]},
            provenance_source="offline_nmap_parser",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=(EV1_ID, EV2_ID),
        )
        self.assertEqual(obs.observation_id, OBS1_ID)
        self.assertEqual(obs.record_id, OBS1_ID)
        self.assertEqual(obs.assessment_id, ASM_ID)
        self.assertEqual(obs.asset_id, AST_HOST_ID)
        self.assertEqual(obs.observation_type, "port_scan")
        self.assertEqual(obs.observed_value["open_ports"], (22, 80, 443))
        self.assertEqual(obs.provenance_source, "offline_nmap_parser")
        self.assertEqual(obs.collected_at, self.now)
        self.assertIs(obs.authentication_mode, AuthenticationMode.UNAUTHENTICATED)
        self.assertIs(obs.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(obs.evidence_ids, (EV1_ID, EV2_ID))
        self.assertEqual(obs.domain_schema_version, "1.0")

    def test_security_record_protocol_conformance(self) -> None:
        """Observation satisfies the SecurityRecord protocol via record_id property."""
        obs = Observation(
            observation_id=OBS1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            observation_type="os_fingerprint",
            observed_value="Linux 5.15",
            provenance_source="passive_scan",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.AUTHENTICATED,
            confidence=ConfidenceLevel.MEDIUM,
        )
        self.assertIsInstance(obs, SecurityRecord)
        self.assertEqual(obs.record_id, OBS1_ID)
        self.assertEqual(obs.assessment_id, ASM_ID)
        self.assertEqual(obs.domain_schema_version, "1.0")

    def test_string_coercion_for_enums(self) -> None:
        """Valid string arguments for authentication_mode and confidence coerce to Enum."""
        obs = Observation(
            observation_id=OBS1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            observation_type="banner",
            observed_value="SSH-2.0-OpenSSH",
            provenance_source="banner_grab",
            collected_at=self.now,
            authentication_mode="unauthenticated",  # type: ignore[arg-type]
            confidence="high",  # type: ignore[arg-type]
        )
        self.assertIs(obs.authentication_mode, AuthenticationMode.UNAUTHENTICATED)
        self.assertIs(obs.confidence, ConfidenceLevel.HIGH)

    def test_invalid_enum_arguments_raise(self) -> None:
        """Invalid string or incompatible type for enum fields raises ValueError or TypeError."""
        with self.assertRaises(ValueError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
                authentication_mode="invalid_auth",  # type: ignore[arg-type]
                confidence=ConfidenceLevel.HIGH,
            )

        with self.assertRaises(ValueError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
                authentication_mode=AuthenticationMode.AUTHENTICATED,
                confidence="extreme",  # type: ignore[arg-type]
            )

        with self.assertRaises(TypeError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
                authentication_mode=123,  # type: ignore[arg-type]
                confidence=ConfidenceLevel.HIGH,
            )

    def test_collected_at_utc_validation(self) -> None:
        """collected_at must be a timezone-aware UTC datetime."""
        with self.assertRaises(ValueError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src",
                datetime(2026, 1, 1, 12, 0, 0),
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )

        est = timezone(timedelta(hours=-5))
        with self.assertRaises(ValueError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src",
                datetime(2026, 1, 1, 12, 0, 0, tzinfo=est),
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )

    def test_evidence_ids_normalization_and_validation(self) -> None:
        """evidence_ids must normalize iterables to tuple and reject blank or invalid UUIDs."""
        obs = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            evidence_ids=[EV1_ID, EV2_ID],
        )
        self.assertEqual(obs.evidence_ids, (EV1_ID, EV2_ID))

        with self.assertRaises(ValueError):
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
                evidence_ids=(EV1_ID, "not-a-uuid"),
            )

    def test_immutability(self) -> None:
        """Observation instance must be frozen."""
        obs = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        with self.assertRaises((AttributeError, TypeError)):
            obs.observation_type = "new_type"  # type: ignore[misc]


class EvidenceModelTests(unittest.TestCase):
    """Test suite verifying the Evidence domain entity (M8.3)."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_valid_minimal_evidence(self) -> None:
        """Evidence constructs cleanly with defaults for retention_class, excerpt, and version."""
        evi = Evidence(
            evidence_id=EV1_ID,
            assessment_id=ASM_ID,
            source_type="nmap_scan",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="evidence/nmap.xml",
        )
        self.assertEqual(evi.evidence_id, EV1_ID)
        self.assertEqual(evi.record_id, EV1_ID)
        self.assertEqual(evi.assessment_id, ASM_ID)
        self.assertEqual(evi.source_type, "nmap_scan")
        self.assertEqual(evi.collected_at, self.now)
        self.assertEqual(evi.digest, DIGEST_1)
        self.assertEqual(evi.content_ref, "evidence/nmap.xml")
        self.assertEqual(evi.retention_class, "standard")
        self.assertIsNone(evi.excerpt)
        self.assertEqual(evi.domain_schema_version, "1.0")

    def test_valid_full_evidence(self) -> None:
        """Evidence constructs cleanly with all optional fields provided."""
        evi = Evidence(
            evidence_id=EV2_ID,
            assessment_id=ASM_ID,
            source_type="config_file",
            collected_at=self.now,
            digest="SHA256:" + DIGEST_2.upper(),
            content_ref="s3://evidence-bucket/config.json",
            retention_class="compliance",
            excerpt="PermitRootLogin yes",
            domain_schema_version="1.0",
        )
        self.assertEqual(evi.evidence_id, EV2_ID)
        self.assertEqual(evi.digest, DIGEST_2)
        self.assertEqual(evi.retention_class, "compliance")
        self.assertEqual(evi.excerpt, "PermitRootLogin yes")

    def test_evidence_is_frozen_dataclass(self) -> None:
        """Evidence attributes cannot be mutated after instantiation."""
        evi = Evidence(
            evidence_id=EV1_ID,
            assessment_id=ASM_ID,
            source_type="nmap_scan",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="evidence/nmap.xml",
        )
        with self.assertRaises((AttributeError, TypeError)):
            evi.source_type = "mutated"  # type: ignore[misc]

    def test_evidence_satisfies_security_record_protocol(self) -> None:
        """Evidence satisfies SecurityRecord protocol via record_id, assessment_id, and version."""
        evi = Evidence(
            evidence_id=EV1_ID,
            assessment_id=ASM_ID,
            source_type="nmap_scan",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="evidence/nmap.xml",
        )
        self.assertIsInstance(evi, SecurityRecord)
        self.assertEqual(evi.record_id, EV1_ID)
        self.assertEqual(evi.assessment_id, ASM_ID)
        self.assertEqual(evi.domain_schema_version, "1.0")

    def test_evidence_uuid_validation(self) -> None:
        """evidence_id and assessment_id must be valid RFC 4122 UUIDv4 strings."""
        with self.assertRaises(ValueError):
            Evidence("invalid-uuid", ASM_ID, "tool", self.now, DIGEST_1, "ref")
        v1_uuid = str(uuid.uuid1())
        with self.assertRaises(ValueError):
            Evidence(v1_uuid, ASM_ID, "tool", self.now, DIGEST_1, "ref")
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, "invalid-uuid", "tool", self.now, DIGEST_1, "ref")
        with self.assertRaises(TypeError):
            Evidence(12345, ASM_ID, "tool", self.now, DIGEST_1, "ref")  # type: ignore[arg-type]

    def test_evidence_source_type_validation(self) -> None:
        """source_type must be a non-empty string without whitespace padding."""
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "", self.now, DIGEST_1, "ref")
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "   ", self.now, DIGEST_1, "ref")
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, " tool ", self.now, DIGEST_1, "ref")
        with self.assertRaises(TypeError):
            Evidence(EV1_ID, ASM_ID, None, self.now, DIGEST_1, "ref")  # type: ignore[arg-type]

    def test_evidence_timestamp_validation(self) -> None:
        """collected_at must be a timezone-aware UTC datetime."""
        naive = datetime(2026, 1, 1, 12, 0, 0)
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", naive, DIGEST_1, "ref")
        non_utc = timezone(timedelta(hours=5))
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", datetime(2026, 1, 1, 12, 0, 0, tzinfo=non_utc), DIGEST_1, "ref")
        with self.assertRaises(TypeError):
            Evidence(EV1_ID, ASM_ID, "tool", "2026-01-01T10:00:00Z", DIGEST_1, "ref")  # type: ignore[arg-type]

    def test_evidence_digest_validation(self) -> None:
        """digest must be a 64-character hexadecimal SHA-256 string."""
        evi = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref")
        self.assertEqual(evi.digest, DIGEST_1)

        evi_upper = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1.upper(), "ref")
        self.assertEqual(evi_upper.digest, DIGEST_1)

        evi_prefix = Evidence(EV1_ID, ASM_ID, "tool", self.now, f"sha256:{DIGEST_1}", "ref")
        self.assertEqual(evi_prefix.digest, DIGEST_1)

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, "abcd1234", "ref")

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1 + "aa", "ref")

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, "z" * 64, "ref")

        with self.assertRaises(TypeError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, 12345, "ref")  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, f" {DIGEST_1} ", "ref")

    def test_evidence_content_ref_validation(self) -> None:
        """content_ref must be a non-empty string without whitespace padding."""
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "")
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "   ")
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, " ref ")
        with self.assertRaises(TypeError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, None)  # type: ignore[arg-type]

    def test_evidence_prohibited_secrets_in_content_ref(self) -> None:
        """content_ref must reject prohibited plaintext secret patterns."""
        for pattern in (
            "BEGIN PRIVATE KEY",
            "BEGIN RSA PRIVATE KEY",
            "BEGIN OPENSSH PRIVATE KEY",
            "password=secret123",
            "passwd=admin",
            "SECRET_KEY=abcd",
            "api_key=secret",
            "bearer eyJhbGciOi...",
        ):
            with self.subTest(pattern=pattern):
                with self.assertRaises(ValueError) as ctx:
                    Evidence(
                        EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, f"evidence/{pattern}/file"
                    )
                self.assertIn("prohibited plaintext secret pattern", str(ctx.exception))

    def test_evidence_retention_class_validation(self) -> None:
        """retention_class must be one of allowed classes."""
        for valid_cls in ALLOWED_RETENTION_CLASSES:
            evi = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", retention_class=valid_cls)
            self.assertEqual(evi.retention_class, valid_cls)

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", retention_class="invalid_class")
        with self.assertRaises(TypeError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", retention_class=123)  # type: ignore[arg-type]

    def test_evidence_excerpt_validation(self) -> None:
        """excerpt must be bounded (<= 4096 chars), non-empty string if provided, free of secrets."""
        evi = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt=None)
        self.assertIsNone(evi.excerpt)

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt="")

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt="   ")

        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt=" valid excerpt ")

        with self.assertRaises(TypeError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt=123)  # type: ignore[arg-type]

        too_long = "x" * (MAX_EXCERPT_LENGTH + 1)
        with self.assertRaises(ValueError) as ctx:
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt=too_long)
        self.assertIn("exceeds maximum allowed length", str(ctx.exception))

        max_str = "x" * MAX_EXCERPT_LENGTH
        evi_max = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt=max_str)
        self.assertEqual(len(evi_max.excerpt), MAX_EXCERPT_LENGTH)

        with self.assertRaises(ValueError):
            Evidence(
                EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref",
                excerpt="-----BEGIN RSA PRIVATE KEY----- abc",
            )

    def test_evidence_domain_schema_version_validation(self) -> None:
        """domain_schema_version must be exactly '1.0'."""
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", domain_schema_version="2.0")
        with self.assertRaises(ValueError):
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", domain_schema_version="")

    def test_evidence_hashable(self) -> None:
        """Evidence instances are hashable and usable in sets."""
        evi1 = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref")
        evi2 = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref")
        self.assertIsInstance(hash(evi1), int)
        self.assertEqual(hash(evi1), hash(evi2))
        self.assertEqual(len({evi1, evi2}), 1)


class FindingModelTests(unittest.TestCase):
    """Test suite verifying the Finding domain entity (M8.3)."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_valid_minimal_finding(self) -> None:
        """Finding constructs cleanly with minimal required non-empty collections."""
        fnd = Finding(
            finding_id=FND1_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST_ID,),
            title="Weak Password Policy",
            explanation="Password complexity rules are not enforced.",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )
        self.assertEqual(fnd.finding_id, FND1_ID)
        self.assertEqual(fnd.record_id, FND1_ID)
        self.assertEqual(fnd.assessment_id, ASM_ID)
        self.assertEqual(fnd.subject_asset_ids, (AST_HOST_ID,))
        self.assertEqual(fnd.title, "Weak Password Policy")
        self.assertEqual(fnd.explanation, "Password complexity rules are not enforced.")
        self.assertEqual(fnd.evidence_type, EvidenceType.OBSERVED)
        self.assertEqual(fnd.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(fnd.verification_status, VerificationStatus.UNVERIFIED)
        self.assertEqual(fnd.created_at, self.now)
        self.assertEqual(fnd.supporting_observation_ids, (OBS1_ID,))
        self.assertEqual(fnd.evidence_ids, (EV1_ID,))
        self.assertEqual(fnd.severity, "medium")
        self.assertEqual(fnd.finding_type, "weakness")
        self.assertEqual(fnd.domain_schema_version, "1.0")

    def test_finding_rejects_empty_supporting_observations(self) -> None:
        """Finding rejects empty supporting_observation_ids during construction."""
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(),
                evidence_ids=(EV1_ID,),
            )
        self.assertIn("must not be empty", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=[],
                evidence_ids=(EV1_ID,),
            )
        self.assertIn("must not be empty", str(ctx.exception))

    def test_finding_rejects_empty_evidence_ids(self) -> None:
        """Finding rejects empty evidence_ids during construction."""
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=(),
            )
        self.assertIn("must not be empty", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=[],
            )
        self.assertIn("must not be empty", str(ctx.exception))

    def test_valid_full_finding(self) -> None:
        """Finding constructs cleanly with all optional and non-default fields."""
        fnd = Finding(
            finding_id=FND2_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST_ID, AST_SVC1_ID),
            title="CVE-2023-38408 OpenSSH PKCS#11 Forwarding",
            explanation="Remote code execution flaw in ssh-agent forwarded keys.",
            evidence_type="observed",
            confidence="high",
            verification_status="verified",
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID, OBS2_ID),
            evidence_ids=(EV1_ID,),
            severity="critical",
            finding_type="vulnerability",
            domain_schema_version="1.0",
        )
        self.assertEqual(fnd.finding_id, FND2_ID)
        self.assertEqual(fnd.evidence_type, EvidenceType.OBSERVED)
        self.assertEqual(fnd.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(fnd.verification_status, VerificationStatus.VERIFIED)
        self.assertEqual(fnd.supporting_observation_ids, (OBS1_ID, OBS2_ID))
        self.assertEqual(fnd.evidence_ids, (EV1_ID,))
        self.assertEqual(fnd.severity, "critical")
        self.assertEqual(fnd.finding_type, "vulnerability")

    def test_finding_is_frozen_dataclass(self) -> None:
        """Finding attributes cannot be mutated after instantiation."""
        fnd = Finding(
            finding_id=FND1_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST_ID,),
            title="Weak Password Policy",
            explanation="Password complexity rules are not enforced.",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )
        with self.assertRaises((AttributeError, TypeError)):
            fnd.title = "New Title"  # type: ignore[misc]

    def test_finding_satisfies_security_record_protocol(self) -> None:
        """Finding satisfies SecurityRecord protocol via record_id, assessment_id, and version."""
        fnd = Finding(
            finding_id=FND1_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST_ID,),
            title="Weak Password Policy",
            explanation="Password complexity rules are not enforced.",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )
        self.assertIsInstance(fnd, SecurityRecord)
        self.assertEqual(fnd.record_id, FND1_ID)
        self.assertEqual(fnd.assessment_id, ASM_ID)
        self.assertEqual(fnd.domain_schema_version, "1.0")

    def test_finding_uuid_validation(self) -> None:
        """finding_id and assessment_id must be valid RFC 4122 UUIDv4 strings."""
        with self.assertRaises(ValueError):
            Finding(
                "invalid-uuid", ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        v1_uuid = str(uuid.uuid1())
        with self.assertRaises(ValueError):
            Finding(
                v1_uuid, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, "not-a-uuid", (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )

    def test_finding_subject_asset_ids_validation(self) -> None:
        """subject_asset_ids must be non-empty sequence of valid UUIDv4 strings without duplicates."""
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        self.assertIn("must not be empty", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID, AST_HOST_ID), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        self.assertIn("contains duplicate asset ID", str(ctx.exception))

        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, ("not-a-uuid",), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )

        with self.assertRaises(TypeError):
            Finding(
                FND1_ID, ASM_ID, AST_HOST_ID, "Title", "Expl",  # type: ignore[arg-type]
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
                self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )

        raw_list = [AST_HOST_ID, AST_SVC1_ID]
        fnd = Finding(
            FND1_ID, ASM_ID, raw_list, "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED,
            self.now, supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        self.assertEqual(fnd.subject_asset_ids, (AST_HOST_ID, AST_SVC1_ID))
        raw_list.append(AST_SVC2_ID)
        self.assertEqual(fnd.subject_asset_ids, (AST_HOST_ID, AST_SVC1_ID))

    def test_finding_title_and_explanation_validation(self) -> None:
        """Title and explanation must be non-empty clean strings without whitespace padding or secrets."""
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), " Title ", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", " Expl ",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Password=admin123 exposed", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        self.assertIn("prohibited plaintext secret pattern", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Bearer eyJhbGciOi...",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        self.assertIn("prohibited plaintext secret pattern", str(ctx.exception))

    def test_finding_enum_coercion_and_validation(self) -> None:
        """Enums coerce cleanly from strings and reject invalid values."""
        fnd = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            "inferred", "medium", "rejected", self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        self.assertIs(fnd.evidence_type, EvidenceType.INFERRED)
        self.assertIs(fnd.confidence, ConfidenceLevel.MEDIUM)
        self.assertIs(fnd.verification_status, VerificationStatus.REJECTED)

        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                "invalid_enum", ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, "invalid_confidence", VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, "invalid_status", self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )

    def test_status_dimensions_orthogonality(self) -> None:
        """VerificationStatus, ConfidenceLevel, and EvidenceType remain strictly orthogonal."""
        fnd_high_unverified = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        self.assertEqual(fnd_high_unverified.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(fnd_high_unverified.verification_status, VerificationStatus.UNVERIFIED)

        fnd_low_verified = Finding(
            FND2_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.MODELED, ConfidenceLevel.LOW, VerificationStatus.VERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        self.assertEqual(fnd_low_verified.confidence, ConfidenceLevel.LOW)
        self.assertEqual(fnd_low_verified.verification_status, VerificationStatus.VERIFIED)

        fnd_high_rejected = Finding(
            FND3_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.INFERRED, ConfidenceLevel.HIGH, VerificationStatus.REJECTED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        self.assertEqual(fnd_high_rejected.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(fnd_high_rejected.verification_status, VerificationStatus.REJECTED)

    def test_finding_foreign_key_collections_validation(self) -> None:
        """supporting_observation_ids and evidence_ids reject duplicates and invalid UUIDs."""
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID, OBS1_ID),
                evidence_ids=(EV1_ID,),
            )
        self.assertIn("contains duplicate observation ID", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=(EV1_ID, EV1_ID),
            )
        self.assertIn("contains duplicate evidence ID", str(ctx.exception))

        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=("not-a-uuid",),
                evidence_ids=(EV1_ID,),
            )
        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=("not-a-uuid",),
            )

    def test_finding_severity_and_finding_type_validation(self) -> None:
        """severity and finding_type must be in allowed sets."""
        for sev in ALLOWED_SEVERITIES:
            fnd = Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=(EV1_ID,),
                severity=sev,
            )
            self.assertEqual(fnd.severity, sev)

        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=(EV1_ID,),
                severity="unknown_severity",
            )

        for ftype in ALLOWED_FINDING_TYPES:
            fnd = Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=(EV1_ID,),
                finding_type=ftype,
            )
            self.assertEqual(fnd.finding_type, ftype)

        with self.assertRaises(ValueError):
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,),
                evidence_ids=(EV1_ID,),
                finding_type="unknown_type",
            )

    def test_finding_hashable(self) -> None:
        """Finding instances are hashable and usable in sets."""
        fnd1 = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )
        fnd2 = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )
        self.assertIsInstance(hash(fnd1), int)
        self.assertEqual(hash(fnd1), hash(fnd2))
        self.assertEqual(len({fnd1, fnd2}), 1)


class ReferentialValidationTests(unittest.TestCase):
    """Test suite verifying cross-entity referential integrity and identity invariants."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="Alpha Corp Penetration Test",
            authorization_scope=("10.0.0.0/16",),
            operator="sec_team",
            created_at=self.now,
        )
        self.asset_host = Asset(
            record_id=AST_HOST_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Core Database Server",
            criticality="critical",
        )
        self.asset_svc1 = Asset(
            record_id=AST_SVC1_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="SSH Service",
        )
        self.asset_svc2 = Asset(
            record_id=AST_SVC2_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="HTTP Service",
        )
        self.asset_svc3 = Asset(
            record_id=AST_SVC3_ID,
            assessment_id=ASM_ID,
            asset_type="service",
            display_name="HTTPS Service",
        )
        self.host = Host(
            record_id=HOST_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            hostname="db.alpha.corp",
            platform_family="linux",
            os_summary="Ubuntu 22.04 LTS",
        )
        self.svc1 = Service(
            record_id=SVC1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC1_ID,
            host_id=HOST_ID,
            service_name="ssh",
            protocol="tcp",
            port_number=22,
        )
        self.svc2 = Service(
            record_id=SVC2_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC2_ID,
            host_id=HOST_ID,
            service_name="http",
            protocol="tcp",
            port_number=80,
        )
        self.svc3 = Service(
            record_id=SVC3_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC3_ID,
            host_id=HOST_ID,
            service_name="https",
            protocol="tcp",
            port_number=443,
        )
        self.obs1 = Observation(
            observation_id=OBS1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            observation_type="os_kernel",
            observed_value="Linux 5.15.0",
            provenance_source="inventory",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.AUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.obs2 = Observation(
            observation_id=OBS2_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST_ID,
            observation_type="open_ports",
            observed_value=[22, 80, 443],
            provenance_source="nmap",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.obs3 = Observation(
            observation_id=OBS3_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC1_ID,
            observation_type="banner",
            observed_value="SSH-2.0-OpenSSH_8.9p1",
            provenance_source="ssh_client",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.obs4 = Observation(
            observation_id=OBS4_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC2_ID,
            observation_type="http_server_header",
            observed_value="nginx/1.18.0",
            provenance_source="curl",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.obs5 = Observation(
            observation_id=OBS5_ID,
            assessment_id=ASM_ID,
            asset_id=AST_SVC3_ID,
            observation_type="tls_certificate_subject",
            observed_value="CN=db.alpha.corp",
            provenance_source="openssl_s_client",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
        )
        self.evidence1 = Evidence(
            evidence_id=EV1_ID,
            assessment_id=ASM_ID,
            source_type="nmap_xml",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="artifacts/nmap_scan_01.xml",
            retention_class="standard",
            excerpt="PORT 22/tcp open ssh",
        )
        self.evidence2 = Evidence(
            evidence_id=EV2_ID,
            assessment_id=ASM_ID,
            source_type="config_file",
            collected_at=self.now,
            digest=DIGEST_2,
            content_ref="artifacts/sshd_config",
            retention_class="compliance",
            excerpt="PermitRootLogin yes",
        )
        self.finding1 = Finding(
            finding_id=FND1_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST_ID, AST_SVC1_ID),
            title="SSH Direct Root Authentication",
            explanation="The SSH server permits direct root login.",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID, EV2_ID),
            severity="high",
            finding_type="misconfiguration",
        )
        self.finding2 = Finding(
            finding_id=FND2_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_SVC2_ID,),
            title="Insecure Plaintext HTTP",
            explanation="Service operates unencrypted plaintext HTTP transport.",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS2_ID,),
            evidence_ids=(EV1_ID,),
            severity="medium",
            finding_type="exposure",
        )

    def test_golden_path_multi_service_host_registration(self) -> None:
        """Validate fixture with 1 host, 3 registered services, and 5 observations successfully passes."""
        validate_security_records(
            assessment=self.assessment,
            assets=[self.asset_host, self.asset_svc1, self.asset_svc2, self.asset_svc3],
            hosts=[self.host],
            services=[self.svc1, self.svc2, self.svc3],
            observations=[self.obs1, self.obs2, self.obs3, self.obs4, self.obs5],
        )

    def test_parameter_defaults_succeed(self) -> None:
        """Calling validate_security_records with only Assessment succeeds."""
        validate_security_records(self.assessment)

    def test_invalid_parameter_types_raise_type_error(self) -> None:
        """Non-dataclass arguments passed to validate_security_records raise TypeError."""
        with self.assertRaises(TypeError):
            validate_security_records("not_an_assessment")  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            validate_security_records(self.assessment, assets=["not_an_asset"])  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            validate_security_records(self.assessment, hosts=["not_a_host"])  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            validate_security_records(self.assessment, services=["not_a_service"])  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            validate_security_records(self.assessment, observations=["not_an_obs"])  # type: ignore[arg-type]

    def test_duplicate_record_id_rejection(self) -> None:
        """Duplicate record IDs within or across entity types raise ValueError."""
        dup_asset = Asset(AST_HOST_ID, ASM_ID, "host", "Duplicate Asset")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, assets=[self.asset_host, dup_asset])
        self.assertIn("Duplicate record ID", str(ctx.exception))

        colliding_asset = Asset(ASM_ID, ASM_ID, "host", "Colliding ID")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, assets=[colliding_asset])
        self.assertIn("Duplicate record ID", str(ctx.exception))

        colliding_host = Host(AST_HOST_ID, ASM_ID, AST_HOST_ID, "Host")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, assets=[self.asset_host], hosts=[colliding_host])
        self.assertIn("Duplicate record ID", str(ctx.exception))

        colliding_svc = Service(HOST_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host, self.asset_svc1],
                hosts=[self.host],
                services=[colliding_svc],
            )
        self.assertIn("Duplicate record ID", str(ctx.exception))

        colliding_obs = Observation(
            SVC1_ID, ASM_ID, AST_HOST_ID, "type", "val", "src", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host, self.asset_svc1],
                hosts=[self.host],
                services=[self.svc1],
                observations=[colliding_obs],
            )
        self.assertIn("Duplicate observation ID", str(ctx.exception))

    def test_assessment_ownership_mismatch_raises(self) -> None:
        """Every child record must have assessment_id matching the assessment.record_id."""
        foreign_asm_id = ASM_ID_2

        bad_asset = Asset(AST_SVC1_ID, foreign_asm_id, "host", "Bad Asset")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, assets=[bad_asset])
        self.assertIn("does not match assessment", str(ctx.exception))

        bad_host = Host(HOST_ID_2, foreign_asm_id, AST_HOST_ID, "node")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, assets=[self.asset_host], hosts=[bad_host])
        self.assertIn("does not match assessment", str(ctx.exception))

        bad_svc = Service(SVC2_ID, foreign_asm_id, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host, self.asset_svc1],
                hosts=[self.host],
                services=[bad_svc],
            )
        self.assertIn("does not match assessment", str(ctx.exception))

        bad_obs = Observation(
            OBS2_ID, foreign_asm_id, AST_HOST_ID, "type", "val", "src", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[bad_obs],
            )
        self.assertIn("does not match assessment", str(ctx.exception))

    def test_host_asset_referential_integrity(self) -> None:
        """Host must reference an existing asset with asset_type='host' in a 1-to-1 relationship."""
        bad_host_unknown = Host(HOST_ID_2, ASM_ID, AST_SVC3_ID, "srv")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, hosts=[bad_host_unknown])
        self.assertIn("references unknown asset_id", str(ctx.exception))

        bad_host_svc_asset = Host(HOST_ID_2, ASM_ID, AST_SVC1_ID, "srv")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_svc1],
                hosts=[bad_host_svc_asset],
            )
        self.assertIn("invalid asset_type 'service'; expected 'host'", str(ctx.exception))

        host_duplicate_claim = Host(HOST_ID_2, ASM_ID, AST_HOST_ID, "srv-clone")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                hosts=[self.host, host_duplicate_claim],
            )
        self.assertIn("already claimed by another Host record", str(ctx.exception))

    def test_service_asset_and_host_referential_integrity(self) -> None:
        """Service must reference an existing service asset (1-to-1) and an existing host."""
        bad_svc_unknown_asset = Service(SVC2_ID, ASM_ID, AST_SVC3_ID, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                hosts=[self.host],
                services=[bad_svc_unknown_asset],
            )
        self.assertIn("references unknown asset_id", str(ctx.exception))

        bad_svc_host_asset = Service(SVC2_ID, ASM_ID, AST_HOST_ID, HOST_ID, "ssh", "tcp", 22)
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                hosts=[self.host],
                services=[bad_svc_host_asset],
            )
        self.assertIn("invalid asset_type 'host'; expected 'service'", str(ctx.exception))

        svc_dup_asset = Service(SVC2_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "alt_ssh", "tcp", 2222)
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host, self.asset_svc1],
                hosts=[self.host],
                services=[self.svc1, svc_dup_asset],
            )
        self.assertIn("already claimed by another Service record", str(ctx.exception))

        bad_svc_unknown_host = Service(SVC2_ID, ASM_ID, AST_SVC2_ID, HOST_ID_2, "ssh", "tcp", 22)
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host, self.asset_svc2],
                hosts=[self.host],
                services=[bad_svc_unknown_host],
            )
        self.assertIn("references unknown host_id", str(ctx.exception))

    def test_observation_asset_referential_integrity(self) -> None:
        """Observation must reference an existing asset."""
        bad_obs = Observation(
            OBS2_ID, ASM_ID, AST_SVC3_ID, "scan", "val", "tool", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[bad_obs],
            )
        self.assertIn("references unknown asset_id", str(ctx.exception))

    def test_golden_path_with_evidence_and_findings(self) -> None:
        """Validate fixture with 1 host, 3 registered services, 5 observations, 2 evidence, and 2 findings passes."""
        validate_security_records(
            assessment=self.assessment,
            assets=[self.asset_host, self.asset_svc1, self.asset_svc2, self.asset_svc3],
            hosts=[self.host],
            services=[self.svc1, self.svc2, self.svc3],
            observations=[self.obs1, self.obs2, self.obs3, self.obs4, self.obs5],
            evidence=[self.evidence1, self.evidence2],
            findings=[self.finding1, self.finding2],
        )

    def test_evidence_and_findings_invalid_parameter_types_raise_type_error(self) -> None:
        """Non-Evidence or non-Finding collections passed raise TypeError."""
        with self.assertRaises(TypeError):
            validate_security_records(self.assessment, evidence=["not_evidence"])  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            validate_security_records(self.assessment, findings=["not_finding"])  # type: ignore[arg-type]

    def test_duplicate_evidence_id_rejection(self) -> None:
        """Duplicate evidence IDs or collision with other entity IDs raises ValueError."""
        dup_evi = Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref2")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                evidence=[self.evidence1, dup_evi],
            )
        self.assertIn("Duplicate evidence ID encountered", str(ctx.exception))

        colliding_evi = Evidence(AST_HOST_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                evidence=[colliding_evi],
            )
        self.assertIn("Duplicate evidence ID encountered", str(ctx.exception))

    def test_duplicate_finding_id_rejection(self) -> None:
        """Duplicate finding IDs or collision with other entity IDs raises ValueError."""
        fnd1 = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title 1", "Expl 1",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        dup_fnd = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Other Title", "Other Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[self.obs1],
                evidence=[self.evidence1],
                findings=[fnd1, dup_fnd],
            )
        self.assertIn("Duplicate finding ID encountered", str(ctx.exception))

        colliding_fnd = Finding(
            EV1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[self.obs1],
                evidence=[self.evidence1],
                findings=[colliding_fnd],
            )
        self.assertIn("Duplicate finding ID encountered", str(ctx.exception))

    def test_evidence_and_finding_assessment_ownership_mismatch(self) -> None:
        """Evidence and Finding must have assessment_id matching the assessment.record_id."""
        foreign_asm_id = ASM_ID_2

        bad_evi = Evidence(EV1_ID, foreign_asm_id, "tool", self.now, DIGEST_1, "ref")
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(self.assessment, evidence=[bad_evi])
        self.assertIn("does not match assessment", str(ctx.exception))

        bad_fnd = Finding(
            FND1_ID, foreign_asm_id, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[self.obs1],
                evidence=[self.evidence1],
                findings=[bad_fnd],
            )
        self.assertIn("does not match assessment", str(ctx.exception))

    def test_observation_evidence_referential_integrity(self) -> None:
        """Observation with evidence_ids must resolve to registered Evidence records."""
        obs_with_evidence = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "scan", "val", "tool", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.HIGH,
            evidence_ids=(EV1_ID,),
        )
        # Succeeded when evidence is provided
        validate_security_records(
            self.assessment,
            assets=[self.asset_host],
            evidence=[self.evidence1],
            observations=[obs_with_evidence],
        )

        # Fails when referenced evidence is missing
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                evidence=[],
                observations=[obs_with_evidence],
            )
        self.assertIn("references unknown evidence_id", str(ctx.exception))

    def test_observation_without_findings_succeeds(self) -> None:
        """Observations are raw measurements and remain fully valid without any associated findings."""
        validate_security_records(
            self.assessment,
            assets=[self.asset_host],
            observations=[self.obs1, self.obs2],
            findings=[],
        )

    def test_evidence_shared_across_multiple_observations_and_findings(self) -> None:
        """Evidence records can be shared by multiple observations and multiple findings."""
        obs_a = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "scan_a", "val_a", "tool", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.HIGH, evidence_ids=(EV1_ID,),
        )
        obs_b = Observation(
            OBS2_ID, ASM_ID, AST_SVC1_ID, "scan_b", "val_b", "tool", self.now,
            AuthenticationMode.UNKNOWN, ConfidenceLevel.HIGH, evidence_ids=(EV1_ID,),
        )
        fnd_a = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title A", "Expl A",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        fnd_b = Finding(
            FND2_ID, ASM_ID, (AST_SVC1_ID,), "Title B", "Expl B",
            EvidenceType.OBSERVED, ConfidenceLevel.MEDIUM, VerificationStatus.VERIFIED, self.now,
            supporting_observation_ids=(OBS2_ID,), evidence_ids=(EV1_ID,),
        )
        validate_security_records(
            self.assessment,
            assets=[self.asset_host, self.asset_svc1],
            evidence=[self.evidence1],
            observations=[obs_a, obs_b],
            findings=[fnd_a, fnd_b],
        )

    def test_finding_subject_asset_referential_integrity(self) -> None:
        """Finding must reference existing subject assets in the assessment."""
        bad_fnd = Finding(
            FND1_ID, ASM_ID, (AST_SVC3_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[self.obs1],
                evidence=[self.evidence1],
                findings=[bad_fnd],
            )
        self.assertIn("references unknown subject asset_id", str(ctx.exception))

    def test_finding_supporting_observation_referential_integrity(self) -> None:
        """Finding must reference existing observations in the assessment."""
        bad_fnd = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS3_ID,),
            evidence_ids=(EV1_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[self.obs1],
                evidence=[self.evidence1],
                findings=[bad_fnd],
            )
        self.assertIn("references unknown supporting observation_id", str(ctx.exception))

    def test_finding_evidence_referential_integrity(self) -> None:
        """Finding must reference existing evidence in the assessment."""
        bad_fnd = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
            EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV3_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                self.assessment,
                assets=[self.asset_host],
                observations=[self.obs1],
                evidence=[self.evidence1],
                findings=[bad_fnd],
            )
        self.assertIn("references unknown evidence_id", str(ctx.exception))

    def test_finding_requires_at_least_one_observation_and_evidence(self) -> None:
        """Finding records strictly require at least one supporting observation and one evidence."""
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(), evidence_ids=(EV1_ID,),
            )
        self.assertIn("supporting_observation_ids must not be empty", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(),
            )
        self.assertIn("evidence_ids must not be empty", str(ctx.exception))

    def test_conflicting_observations_preserved_and_referenced(self) -> None:
        """Conflicting observations on the same asset are preserved and distinguishable."""
        obs_open = Observation(
            OBS1_ID, ASM_ID, AST_HOST_ID, "port_22_status", "OPEN", "nmap", self.now,
            AuthenticationMode.UNAUTHENTICATED, ConfidenceLevel.HIGH,
        )
        obs_closed = Observation(
            OBS2_ID, ASM_ID, AST_HOST_ID, "port_22_status", "FILTERED", "firewall_log", self.now,
            AuthenticationMode.AUTHENTICATED, ConfidenceLevel.HIGH,
        )
        finding_eval = Finding(
            FND1_ID, ASM_ID, (AST_HOST_ID,), "Discrepant Port 22 Reachability",
            "Nmap observed open port 22, but internal firewall log claims filtered.",
            EvidenceType.INFERRED, ConfidenceLevel.MEDIUM, VerificationStatus.UNVERIFIED, self.now,
            supporting_observation_ids=(OBS1_ID, OBS2_ID),
            evidence_ids=(EV1_ID,),
        )
        validate_security_records(
            self.assessment,
            assets=[self.asset_host],
            observations=[obs_open, obs_closed],
            evidence=[self.evidence1],
            findings=[finding_eval],
        )


class SecretHandlingTests(unittest.TestCase):
    """Test suite verifying plaintext credential screening across all M8 models."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_assignment_formats_with_colons_and_equals_rejected(self) -> None:
        """Secret assignments using colon or equals delimiters are strictly rejected."""
        prohibited_samples = [
            "password=my_secret_val",
            "password: my_secret_val",
            "passwd=my_secret_val",
            "passwd: my_secret_val",
            "api_key=my_api_key_123",
            "api_key: my_api_key_123",
            "apikey=my_api_key_123",
            "apikey: my_api_key_123",
            "secret_key=top_secret_val",
            "secret_key: top_secret_val",
            "secret=top_secret_val",
            "secret: top_secret_val",
            "token=bearer_tok_123",
            "token: bearer_tok_123",
            "auth_token=auth_tok_val",
            "auth_token: auth_tok_val",
            "access_token=access_tok_val",
            "access_token: access_tok_val",
            "private_key=key_bytes_raw",
            "private_key: key_bytes_raw",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "-----BEGIN PRIVATE KEY----- abc",
            "-----BEGIN RSA PRIVATE KEY----- abc",
            "-----BEGIN OPENSSH PRIVATE KEY----- abc",
            "-----BEGIN EC PRIVATE KEY----- abc",
            "-----BEGIN DSA PRIVATE KEY----- abc",
            "-----BEGIN PGP PRIVATE KEY----- abc",
        ]
        for secret_str in prohibited_samples:
            with self.subTest(secret=secret_str):
                with self.assertRaises(ValueError) as ctx:
                    Finding(
                        FND1_ID, ASM_ID, (AST_HOST_ID,), secret_str, "Valid explanation",
                        EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                        supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
                    )
                self.assertIn("prohibited plaintext secret pattern", str(ctx.exception))

    def test_secret_values_never_exposed_in_exception_messages(self) -> None:
        """Exception messages must never include the candidate secret or credential value."""
        secret_value = "SUPER_SECRET_PAYLOAD_9876543210"
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), f"password: {secret_value}", "Explanation",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        msg = str(ctx.exception)
        self.assertIn("prohibited plaintext secret pattern", msg)
        self.assertNotIn(secret_value, msg)

    def test_ordinary_analytical_descriptions_succeed(self) -> None:
        """Ordinary cybersecurity analytical descriptions are not falsely flagged as secrets."""
        analytical_phrases = [
            "weak password policy",
            "password complexity rules not enforced",
            "API key rotation required",
            "token expiration window is too long",
            "access token lifetime exceeds threshold",
            "missing auth token verification",
            "secret key storage in KMS",
            "private key permissions should be 600",
            "default credentials found in product documentation",
            "unauthenticated port scan",
            "session token format analysis",
        ]
        for phrase in analytical_phrases:
            with self.subTest(phrase=phrase):
                fnd = Finding(
                    FND1_ID, ASM_ID, (AST_HOST_ID,), phrase, f"Details about {phrase}",
                    EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                    supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
                )
                self.assertEqual(fnd.title, phrase)

    def test_secret_screening_across_all_free_text_fields(self) -> None:
        """Screening applies consistently across all free-text fields in M8 models."""
        secret = "password: forbidden123"

        # Assessment.name
        with self.assertRaises(ValueError) as ctx:
            Assessment(ASM_ID, secret, ("10.0.0.0/24",), "operator", self.now)
        self.assertIn("name contains prohibited plaintext secret pattern", str(ctx.exception))

        # Assessment.operator
        with self.assertRaises(ValueError) as ctx:
            Assessment(ASM_ID, "Assessment", ("10.0.0.0/24",), secret, self.now)
        self.assertIn("operator contains prohibited plaintext secret pattern", str(ctx.exception))

        # Assessment.authorization_scope item
        with self.assertRaises(ValueError) as ctx:
            Assessment(ASM_ID, "Assessment", ("10.0.0.0/24", secret), "operator", self.now)
        self.assertIn("authorization_scope item contains prohibited plaintext secret pattern", str(ctx.exception))

        # Assessment.config (nested dict with secret string value)
        with self.assertRaises(ValueError) as ctx:
            Assessment(ASM_ID, "Assessment", ("10.0.0.0/24",), "operator", self.now, config={"nested": secret})
        self.assertIn("config", str(ctx.exception))
        self.assertIn("contains prohibited plaintext secret pattern", str(ctx.exception))

        # Assessment.config (credential key)
        with self.assertRaises(ValueError) as ctx:
            Assessment(ASM_ID, "Assessment", ("10.0.0.0/24",), "operator", self.now, config={"password": "any"})
        self.assertIn("config", str(ctx.exception))
        self.assertIn("contains prohibited plaintext secret pattern", str(ctx.exception))

        # Asset.display_name
        with self.assertRaises(ValueError) as ctx:
            Asset(AST_HOST_ID, ASM_ID, "host", secret)
        self.assertIn("display_name contains prohibited plaintext secret pattern", str(ctx.exception))

        # Asset.environment
        with self.assertRaises(ValueError) as ctx:
            Asset(AST_HOST_ID, ASM_ID, "host", "Host", environment=secret)
        self.assertIn("environment contains prohibited plaintext secret pattern", str(ctx.exception))

        # Asset.tags
        with self.assertRaises(ValueError) as ctx:
            Asset(AST_HOST_ID, ASM_ID, "host", "Host", tags=("web", secret))
        self.assertIn("tag contains prohibited plaintext secret pattern", str(ctx.exception))

        # Host.hostname
        with self.assertRaises(ValueError) as ctx:
            Host(HOST_ID, ASM_ID, AST_HOST_ID, secret)
        self.assertIn("hostname contains prohibited plaintext secret pattern", str(ctx.exception))

        # Host.os_summary
        with self.assertRaises(ValueError) as ctx:
            Host(HOST_ID, ASM_ID, AST_HOST_ID, "srv1", os_summary=secret)
        self.assertIn("os_summary contains prohibited plaintext secret pattern", str(ctx.exception))

        # Service.service_name
        with self.assertRaises(ValueError) as ctx:
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, secret, "tcp", 22)
        self.assertIn("service_name contains prohibited plaintext secret pattern", str(ctx.exception))

        # Service.product
        with self.assertRaises(ValueError) as ctx:
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, product=secret)
        self.assertIn("product contains prohibited plaintext secret pattern", str(ctx.exception))

        # Service.version
        with self.assertRaises(ValueError) as ctx:
            Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST_ID, "ssh", "tcp", 22, version=secret)
        self.assertIn("version contains prohibited plaintext secret pattern", str(ctx.exception))

        # Observation.observation_type
        with self.assertRaises(ValueError) as ctx:
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, secret, "val", "src", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )
        self.assertIn("observation_type contains prohibited plaintext secret pattern", str(ctx.exception))

        # Observation.provenance_source
        with self.assertRaises(ValueError) as ctx:
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", "val", secret, self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )
        self.assertIn("provenance_source contains prohibited plaintext secret pattern", str(ctx.exception))

        # Observation.observed_value (string)
        with self.assertRaises(ValueError) as ctx:
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", secret, "src", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )
        self.assertIn("observed_value contains prohibited plaintext secret pattern", str(ctx.exception))

        # Observation.observed_value (nested list)
        with self.assertRaises(ValueError) as ctx:
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", ["safe", secret], "src", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )
        self.assertIn("observed_value", str(ctx.exception))
        self.assertIn("contains prohibited plaintext secret pattern", str(ctx.exception))

        # Observation.observed_value (dict value)
        with self.assertRaises(ValueError) as ctx:
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", {"key": secret}, "src", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )
        self.assertIn("observed_value", str(ctx.exception))
        self.assertIn("contains prohibited plaintext secret pattern", str(ctx.exception))

        # Observation.observed_value (credential key)
        with self.assertRaises(ValueError) as ctx:
            Observation(
                OBS1_ID, ASM_ID, AST_HOST_ID, "type", {"password": "val"}, "src", self.now,
                AuthenticationMode.UNKNOWN, ConfidenceLevel.UNKNOWN,
            )
        self.assertIn("observed_value", str(ctx.exception))
        self.assertIn("contains prohibited plaintext secret pattern", str(ctx.exception))

        # Evidence.source_type
        with self.assertRaises(ValueError) as ctx:
            Evidence(EV1_ID, ASM_ID, secret, self.now, DIGEST_1, "ref")
        self.assertIn("source_type contains prohibited plaintext secret pattern", str(ctx.exception))

        # Evidence.content_ref
        with self.assertRaises(ValueError) as ctx:
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, secret)
        self.assertIn("content_ref contains prohibited plaintext secret pattern", str(ctx.exception))

        # Evidence.excerpt
        with self.assertRaises(ValueError) as ctx:
            Evidence(EV1_ID, ASM_ID, "tool", self.now, DIGEST_1, "ref", excerpt=secret)
        self.assertIn("excerpt contains prohibited plaintext secret pattern", str(ctx.exception))

        # Finding.title
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), secret, "Expl",
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        self.assertIn("title contains prohibited plaintext secret pattern", str(ctx.exception))

        # Finding.explanation
        with self.assertRaises(ValueError) as ctx:
            Finding(
                FND1_ID, ASM_ID, (AST_HOST_ID,), "Title", secret,
                EvidenceType.OBSERVED, ConfidenceLevel.HIGH, VerificationStatus.UNVERIFIED, self.now,
                supporting_observation_ids=(OBS1_ID,), evidence_ids=(EV1_ID,),
            )
        self.assertIn("explanation contains prohibited plaintext secret pattern", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
