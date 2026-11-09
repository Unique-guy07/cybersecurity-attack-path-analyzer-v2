"""Unit tests for Milestone 8.4: AttackTransition model and M7 condition integration."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import unittest
import uuid

from src.attack_path_analyzer import (
    Assessment,
    Asset,
    AttackTransition,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    Host,
    Observation,
    Service,
    TransitionEvaluationStatus,
    VerificationStatus,
    evaluate_condition,
    evaluate_transition_condition,
    evaluate_transition_status,
    get_condition_identifiers,
    validate_condition_syntax,
    validate_security_records,
)

# Standard deterministic UUIDv4 fixtures for testing
ASM_ID = "00000000-0000-4000-8000-000000000001"
ASM_ID_2 = "00000000-0000-4000-8000-000000000002"
AST_HOST1_ID = "00000000-0000-4000-8000-000000000010"
AST_HOST2_ID = "00000000-0000-4000-8000-000000000011"
AST_SVC1_ID = "00000000-0000-4000-8000-000000000012"
AST_OTHER_ID = "00000000-0000-4000-8000-000000000019"
HOST1_ID = "00000000-0000-4000-8000-000000000020"
SVC1_ID = "00000000-0000-4000-8000-000000000030"
OBS1_ID = "00000000-0000-4000-8000-000000000040"
EV1_ID = "00000000-0000-4000-8000-000000000050"
EV2_ID = "00000000-0000-4000-8000-000000000051"
FND1_ID = "00000000-0000-4000-8000-000000000060"
FND2_ID = "00000000-0000-4000-8000-000000000061"
TRANS1_ID = "00000000-0000-4000-8000-000000000070"
TRANS2_ID = "00000000-0000-4000-8000-000000000071"
TRANS3_ID = "00000000-0000-4000-8000-000000000072"
DIGEST_1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class AttackTransitionConstructionTests(unittest.TestCase):
    """Test suite covering AttackTransition construction, field validation, and immutability."""

    def test_valid_construction_full(self) -> None:
        """AttackTransition constructs cleanly with all fields explicitly supplied."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Lateral movement via SSH",
            condition="ssh_key_known and not ip_restricted",
            weakness="CWE-287",
            evidence_type=EvidenceType.INFERRED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
            domain_schema_version="1.0",
        )
        self.assertEqual(trans.transition_id, TRANS1_ID)
        self.assertEqual(trans.record_id, TRANS1_ID)
        self.assertEqual(trans.assessment_id, ASM_ID)
        self.assertEqual(trans.source_asset_id, AST_HOST1_ID)
        self.assertEqual(trans.target_asset_id, AST_HOST2_ID)
        self.assertEqual(trans.label, "Lateral movement via SSH")
        self.assertEqual(trans.condition, "ssh_key_known and not ip_restricted")
        self.assertEqual(trans.weakness, "CWE-287")
        self.assertEqual(trans.evidence_type, EvidenceType.INFERRED)
        self.assertEqual(trans.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertEqual(trans.verification_status, VerificationStatus.VERIFIED)
        self.assertEqual(trans.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(trans.finding_ids, (FND1_ID,))
        self.assertEqual(trans.evidence_ids, (EV1_ID,))
        self.assertEqual(trans.domain_schema_version, "1.0")

    def test_default_values(self) -> None:
        """AttackTransition applies correct defaults when optional fields are omitted."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Default Transition",
        )
        self.assertIsNone(trans.condition)
        self.assertIsNone(trans.weakness)
        self.assertEqual(trans.evidence_type, EvidenceType.MODELED)
        self.assertEqual(trans.evaluation_status, TransitionEvaluationStatus.NOT_EVALUATED)
        self.assertEqual(trans.verification_status, VerificationStatus.UNVERIFIED)
        self.assertEqual(trans.confidence, ConfidenceLevel.MEDIUM)
        self.assertEqual(trans.finding_ids, ())
        self.assertEqual(trans.evidence_ids, ())
        self.assertEqual(trans.domain_schema_version, "1.0")
        self.assertEqual(trans.record_id, TRANS1_ID)

    def test_valid_uuid4_identifiers(self) -> None:
        """Valid lowercase and uppercase UUIDv4 strings are accepted for all ID fields."""
        v4_str = str(uuid.uuid4())
        trans = AttackTransition(
            transition_id=v4_str,
            assessment_id=v4_str,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Valid UUIDs",
            finding_ids=(v4_str,),
            evidence_ids=(v4_str,),
        )
        self.assertEqual(trans.transition_id, v4_str)

        v4_upper = str(uuid.uuid4()).upper()
        trans_upper = AttackTransition(
            transition_id=v4_upper,
            assessment_id=v4_upper,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Valid Upper UUIDs",
        )
        self.assertEqual(trans_upper.transition_id, v4_upper)

    def test_invalid_uuid_identifiers(self) -> None:
        """Malformed UUIDs and non-v4 UUIDs are rejected across all ID fields."""
        bad_ids = [
            "not-a-uuid",
            "trans-00000000-0000-4000-8000-000000000001",  # Prefixed identifiers forbidden
            "00000000-0000-0000-0000-000000000000",        # Nil UUID (version 0)
            "00000000-0000-1000-8000-000000000001",        # UUIDv1
            "00000000-0000-5000-8000-000000000001",        # UUIDv5
            "  " + TRANS1_ID,                               # Leading whitespace
            TRANS1_ID + "  ",                               # Trailing whitespace
            TRANS1_ID.replace("-", ""),                     # Unhyphenated
        ]
        for bad in bad_ids:
            with self.subTest(bad_id=bad):
                with self.assertRaises(ValueError):
                    AttackTransition(bad, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label")
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, bad, AST_HOST1_ID, AST_HOST2_ID, "Label")
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, bad, AST_HOST2_ID, "Label")
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, bad, "Label")
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", finding_ids=(bad,))
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", evidence_ids=(bad,))

    def test_non_string_uuid_raises_type_error(self) -> None:
        """Non-string ID arguments raise TypeError."""
        for non_str in (123, None, [TRANS1_ID], uuid.UUID(TRANS1_ID)):
            with self.subTest(val=type(non_str).__name__):
                with self.assertRaises(TypeError):
                    AttackTransition(non_str, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label")  # type: ignore[arg-type]

    def test_same_source_and_target_asset_rejection(self) -> None:
        """AttackTransition rejects self-loops where source_asset_id equals target_asset_id."""
        with self.assertRaises(ValueError) as ctx:
            AttackTransition(
                transition_id=TRANS1_ID,
                assessment_id=ASM_ID,
                source_asset_id=AST_HOST1_ID,
                target_asset_id=AST_HOST1_ID,
                label="Self Loop",
            )
        self.assertIn("source_asset_id and target_asset_id must be different", str(ctx.exception))

    def test_empty_label_rejection(self) -> None:
        """AttackTransition rejects empty, whitespace, or padded label strings."""
        for bad_label in ("", "   ", "\t", "\n", "  padded  ", " padded", "padded "):
            with self.subTest(label=repr(bad_label)):
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, bad_label)
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, 123)  # type: ignore[arg-type]

    def test_label_secret_rejection(self) -> None:
        """AttackTransition rejects labels containing prohibited plaintext secret patterns."""
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "password=SecretPass123!")

    def test_invalid_optional_condition_and_weakness_values(self) -> None:
        """Optional condition and weakness must be None or valid non-empty strings."""
        # Non-string raises TypeError
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", condition=123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", weakness=123)  # type: ignore[arg-type]

        # Blank or whitespace-padded raises ValueError
        for blank in ("", "   ", "  padded", "padded  "):
            with self.subTest(blank=blank):
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", condition=blank)
                with self.assertRaises(ValueError):
                    AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", weakness=blank)

        # Secrets in condition or weakness rejected
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", condition="api_key=my_secret_token")
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", weakness="password: leaked")

    def test_valid_condition_accepted_in_constructor(self) -> None:
        """Valid Boolean formulas and propositional conditions are accepted during construction."""
        valid_conditions = [
            "vpn",
            "vpn_active",
            "True",
            "False",
            "vpn and not creds",
            "(a or b) and not c",
            "a and b and c and d",
            "not (x or y)",
        ]
        for cond in valid_conditions:
            with self.subTest(condition=cond):
                trans = AttackTransition(
                    TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Valid Condition",
                    condition=cond,
                )
                self.assertEqual(trans.condition, cond)

    def test_none_condition_accepted_in_constructor(self) -> None:
        """condition=None is accepted during construction and represents an unconditional transition."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Unconditional",
            condition=None,
        )
        self.assertIsNone(trans.condition)

    def test_invalid_condition_syntax_rejected_at_construction(self) -> None:
        """Malformed condition syntax and unwhitelisted constructs are rejected with ValueError during construction."""
        malformed_conditions = [
            "vpn and",            # Trailing operator / syntax error
            "(vpn or",            # Unmatched opening parenthesis
            "vpn creds",          # Missing operator between identifiers
            "def",                # Python reserved keyword
            "a == b",             # Disallowed AST construct: Compare
            "func()",             # Disallowed AST construct: Call
            "not",                # Operator with missing operand
            "a" * 65,             # Identifier exceeding maximum length of 64 chars
            "(((((((((vpn)))))))))",  # AST depth exceeding maximum of 8
        ]
        for malformed in malformed_conditions:
            with self.subTest(condition=malformed):
                with self.assertRaises(ValueError) as ctx:
                    AttackTransition(
                        TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Malformed Condition",
                        condition=malformed,
                    )
                self.assertTrue(len(str(ctx.exception)) > 0)

    def test_invalid_enum_values(self) -> None:
        """Invalid strings or unsupported types for enum fields raise ValueError or TypeError."""
        # String coercion works for valid members
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label",
            evidence_type="observed",  # type: ignore[arg-type]
            evaluation_status="conditions_satisfied",  # type: ignore[arg-type]
            verification_status="verified",  # type: ignore[arg-type]
            confidence="high",  # type: ignore[arg-type]
        )
        self.assertIs(trans.evidence_type, EvidenceType.OBSERVED)
        self.assertIs(trans.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertIs(trans.verification_status, VerificationStatus.VERIFIED)
        self.assertIs(trans.confidence, ConfidenceLevel.HIGH)

        # Invalid string raises ValueError
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", evidence_type="invalid")
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", evaluation_status="invalid")
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", verification_status="invalid")
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", confidence="invalid")

        # Non-string, non-enum raises TypeError
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", evidence_type=123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", evaluation_status=123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", verification_status=123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", confidence=123)  # type: ignore[arg-type]

    def test_invalid_reference_tuple_types(self) -> None:
        """Non-sequence types for finding_ids or evidence_ids raise TypeError; lists are normalized to tuples."""
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", finding_ids="not-a-tuple")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", evidence_ids=123)  # type: ignore[arg-type]

        # List normalized to tuple
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label",
            finding_ids=[FND1_ID],  # type: ignore[arg-type]
            evidence_ids=[EV1_ID],  # type: ignore[arg-type]
        )
        self.assertEqual(trans.finding_ids, (FND1_ID,))
        self.assertIsInstance(trans.finding_ids, tuple)
        self.assertEqual(trans.evidence_ids, (EV1_ID,))
        self.assertIsInstance(trans.evidence_ids, tuple)

    def test_duplicate_finding_ids(self) -> None:
        """Duplicate finding IDs within finding_ids raise ValueError."""
        with self.assertRaises(ValueError) as ctx:
            AttackTransition(
                TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label",
                finding_ids=(FND1_ID, FND1_ID),
            )
        self.assertIn("duplicate finding ID", str(ctx.exception))

    def test_duplicate_evidence_ids(self) -> None:
        """Duplicate evidence IDs within evidence_ids raise ValueError."""
        with self.assertRaises(ValueError) as ctx:
            AttackTransition(
                TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label",
                evidence_ids=(EV1_ID, EV1_ID),
            )
        self.assertIn("duplicate evidence ID", str(ctx.exception))

    def test_invalid_domain_schema_version(self) -> None:
        """domain_schema_version must be exactly '1.0'."""
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", domain_schema_version="2.0")
        with self.assertRaises(ValueError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", domain_schema_version="")
        with self.assertRaises(TypeError):
            AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label", domain_schema_version=1.0)  # type: ignore[arg-type]

    def test_frozen_dataclass_behaviour(self) -> None:
        """AttackTransition is frozen and cannot be mutated after instantiation."""
        trans = AttackTransition(TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label")
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            trans.label = "Mutated"  # type: ignore[misc]
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            trans.evaluation_status = TransitionEvaluationStatus.CONDITIONS_SATISFIED  # type: ignore[misc]

    def test_tuple_immutability(self) -> None:
        """Reference tuples cannot be mutated in place."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Label",
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
        )
        self.assertIsInstance(trans.finding_ids, tuple)
        self.assertIsInstance(trans.evidence_ids, tuple)
        with self.assertRaises(AttributeError):
            trans.finding_ids.append(FND2_ID)  # type: ignore[attr-defined]


class AttackTransitionCrossRecordValidationTests(unittest.TestCase):
    """Test suite verifying referential integrity across AttackTransition and other security entities."""

    def setUp(self) -> None:
        self.now = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
        self.assessment = Assessment(
            record_id=ASM_ID,
            name="Corp Penetration Test",
            authorization_scope=("10.0.0.0/16",),
            operator="sec_team",
            created_at=self.now,
        )
        self.asset_host1 = Asset(
            record_id=AST_HOST1_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Workstation 1",
        )
        self.asset_host2 = Asset(
            record_id=AST_HOST2_ID,
            assessment_id=ASM_ID,
            asset_type="host",
            display_name="Database Server",
        )
        self.host1 = Host(
            record_id=HOST1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST1_ID,
            hostname="ws1.corp.local",
        )
        self.evidence1 = Evidence(
            evidence_id=EV1_ID,
            assessment_id=ASM_ID,
            source_type="nmap",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="ref/1",
        )
        self.evidence2 = Evidence(
            evidence_id=EV2_ID,
            assessment_id=ASM_ID,
            source_type="banner",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="ref/2",
        )
        self.observation1 = Observation(
            observation_id=OBS1_ID,
            assessment_id=ASM_ID,
            asset_id=AST_HOST1_ID,
            observation_type="port_scan",
            observed_value={"port": 22},
            provenance_source="nmap",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=(EV1_ID,),
        )
        self.finding1 = Finding(
            finding_id=FND1_ID,
            assessment_id=ASM_ID,
            subject_asset_ids=(AST_HOST1_ID,),
            title="Weak SSH Configuration",
            explanation="Allows password authentication",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )

    def test_valid_transition_with_existing_records(self) -> None:
        """Valid transition with matching assessment and assets passes validate_security_records."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="SSH Lateral Move",
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
        )
        validate_security_records(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1],
            observations=[self.observation1],
            evidence=[self.evidence1],
            findings=[self.finding1],
            transitions=[trans],
        )

    def test_unknown_assessment_reference(self) -> None:
        """AttackTransition referencing a non-matching assessment_id raises ValueError."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID_2,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Mismatched Assessment",
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                transitions=[trans],
            )
        self.assertIn("does not match assessment", str(ctx.exception))

    def test_unknown_source_asset(self) -> None:
        """AttackTransition referencing unknown source_asset_id raises ValueError."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_OTHER_ID,
            target_asset_id=AST_HOST2_ID,
            label="Unknown Source",
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                transitions=[trans],
            )
        self.assertIn("unknown source_asset_id", str(ctx.exception))

    def test_unknown_target_asset(self) -> None:
        """AttackTransition referencing unknown target_asset_id raises ValueError."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_OTHER_ID,
            label="Unknown Target",
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                transitions=[trans],
            )
        self.assertIn("unknown target_asset_id", str(ctx.exception))

    def test_source_asset_belonging_to_another_assessment(self) -> None:
        """AttackTransition referencing source asset from a different assessment raises ValueError."""
        other_asset = Asset(
            record_id=AST_OTHER_ID,
            assessment_id=ASM_ID_2,
            asset_type="host",
            display_name="Alien Host",
        )
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_OTHER_ID,
            target_asset_id=AST_HOST2_ID,
            label="Cross Assessment Source",
        )
        with self.assertRaises(ValueError):
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2, other_asset],
                transitions=[trans],
            )

    def test_target_asset_belonging_to_another_assessment(self) -> None:
        """AttackTransition referencing target asset from a different assessment raises ValueError."""
        other_asset = Asset(
            record_id=AST_OTHER_ID,
            assessment_id=ASM_ID_2,
            asset_type="host",
            display_name="Alien Host",
        )
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_OTHER_ID,
            label="Cross Assessment Target",
        )
        with self.assertRaises(ValueError):
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2, other_asset],
                transitions=[trans],
            )

    def test_unknown_finding_reference(self) -> None:
        """AttackTransition referencing non-existent finding_id raises ValueError."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Unknown Finding",
            finding_ids=(FND2_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                observations=[self.observation1],
                evidence=[self.evidence1],
                findings=[self.finding1],
                transitions=[trans],
            )
        self.assertIn("unknown finding_id", str(ctx.exception))

    def test_unknown_evidence_reference(self) -> None:
        """AttackTransition referencing non-existent evidence_id raises ValueError."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Unknown Evidence",
            evidence_ids=(EV2_ID,),
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                evidence=[self.evidence1],
                transitions=[trans],
            )
        self.assertIn("unknown evidence_id", str(ctx.exception))

    def test_finding_belonging_to_another_assessment(self) -> None:
        """AttackTransition referencing finding from another assessment raises ValueError."""
        other_finding = Finding(
            finding_id=FND2_ID,
            assessment_id=ASM_ID_2,
            subject_asset_ids=(AST_HOST1_ID,),
            title="Alien Finding",
            explanation="Alien",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            created_at=self.now,
            supporting_observation_ids=(OBS1_ID,),
            evidence_ids=(EV1_ID,),
        )
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Cross Assessment Finding",
            finding_ids=(FND2_ID,),
        )
        with self.assertRaises(ValueError):
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                findings=[other_finding],
                transitions=[trans],
            )

    def test_evidence_belonging_to_another_assessment(self) -> None:
        """AttackTransition referencing evidence from another assessment raises ValueError."""
        other_evidence = Evidence(
            evidence_id=EV2_ID,
            assessment_id=ASM_ID_2,
            source_type="nmap",
            collected_at=self.now,
            digest=DIGEST_1,
            content_ref="ref/2",
        )
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Cross Assessment Evidence",
            evidence_ids=(EV2_ID,),
        )
        with self.assertRaises(ValueError):
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                evidence=[other_evidence],
                transitions=[trans],
            )

    def test_duplicate_transition_id(self) -> None:
        """Two AttackTransitions with the same transition_id raise ValueError."""
        trans_a = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Transition A"
        )
        trans_b = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Transition B"
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                transitions=[trans_a, trans_b],
            )
        self.assertIn("Duplicate transition ID", str(ctx.exception))

    def test_global_duplicate_id_across_entity_categories(self) -> None:
        """AttackTransition colliding with an Asset or Finding ID raises ValueError."""
        colliding_trans = AttackTransition(
            transition_id=AST_HOST1_ID,  # Collides with Asset ID
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Colliding ID",
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                transitions=[colliding_trans],
            )
        self.assertIn("Duplicate transition ID", str(ctx.exception))

    def test_empty_finding_and_evidence_references_accepted(self) -> None:
        """Transitions with empty finding_ids and evidence_ids validate cleanly."""
        trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Empty References Modeled",
            finding_ids=(),
            evidence_ids=(),
        )
        validate_security_records(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            transitions=[trans],
        )

    def test_multiple_transitions_with_identical_source_and_target_accepted(self) -> None:
        """Multiple AttackTransitions between the exact same assets are accepted (multigraph readiness)."""
        trans_ssh = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Path A: SSH lateral move",
            condition="ssh_creds_valid",
        )
        trans_smb = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Path B: SMB exploit",
            condition="smb_signing_disabled",
        )
        validate_security_records(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            transitions=[trans_ssh, trans_smb],
        )

    def test_parallel_transitions_same_endpoints_distinct_ids(self) -> None:
        """Two distinct AttackTransitions can share source and target assets while retaining unique UUIDv4s."""
        trans_a = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Exploit Pathway",
            condition="cve_2024_exploit",
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
        )
        trans_b = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Stolen Credentials Pathway",
            condition="valid_creds",
            finding_ids=(FND1_ID,),
            evidence_ids=(EV1_ID,),
        )

        # 1. Endpoints are identical
        self.assertEqual(trans_a.source_asset_id, trans_b.source_asset_id)
        self.assertEqual(trans_a.target_asset_id, trans_b.target_asset_id)

        # 2. Each transition retains its own unique UUIDv4 transition ID
        self.assertNotEqual(trans_a.transition_id, trans_b.transition_id)
        self.assertEqual(uuid.UUID(trans_a.transition_id).version, 4)
        self.assertEqual(uuid.UUID(trans_b.transition_id).version, 4)

        # 3. Both transitions validate successfully in validate_security_records
        validate_security_records(
            assessment=self.assessment,
            assets=[self.asset_host1, self.asset_host2],
            hosts=[self.host1],
            observations=[self.observation1],
            evidence=[self.evidence1],
            findings=[self.finding1],
            transitions=[trans_a, trans_b],
        )

        # 4. Duplicate ID collision is still strictly enforced (rules not weakened)
        colliding_trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Colliding Parallel Edge",
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                hosts=[self.host1],
                observations=[self.observation1],
                evidence=[self.evidence1],
                findings=[self.finding1],
                transitions=[trans_a, colliding_trans],
            )
        self.assertIn("Duplicate transition ID", str(ctx.exception))

        # 5. Referential integrity to non-existent assets is still strictly enforced
        bad_target_trans = AttackTransition(
            transition_id=TRANS2_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_OTHER_ID,
            label="Unknown Target Asset",
        )
        with self.assertRaises(ValueError) as ctx:
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                hosts=[self.host1],
                observations=[self.observation1],
                evidence=[self.evidence1],
                findings=[self.finding1],
                transitions=[trans_a, bad_target_trans],
            )
        self.assertIn("unknown target_asset_id", str(ctx.exception))

    def test_non_attack_transition_in_collection_raises_type_error(self) -> None:
        """Non-AttackTransition object in transitions argument raises TypeError."""
        with self.assertRaises(TypeError):
            validate_security_records(
                assessment=self.assessment,
                assets=[self.asset_host1, self.asset_host2],
                transitions=["not_a_transition"],  # type: ignore[list-item]
            )


class AttackTransitionConditionAdapterTests(unittest.TestCase):
    """Test suite verifying M7 condition evaluation adapter integration."""

    def setUp(self) -> None:
        self.base_trans = AttackTransition(
            transition_id=TRANS1_ID,
            assessment_id=ASM_ID,
            source_asset_id=AST_HOST1_ID,
            target_asset_id=AST_HOST2_ID,
            label="Test Transition",
        )

    def test_no_condition_evaluates_to_satisfied(self) -> None:
        """A transition with condition=None evaluates to CONDITIONS_SATISFIED unconditionally."""
        trans = self.base_trans
        self.assertIsNone(trans.condition)

        # Evaluates to CONDITIONS_SATISFIED with None, empty, or populated context
        for ctx in (None, {}, {"vpn": True}, frozenset(), frozenset({"vpn"})):
            with self.subTest(context=ctx):
                result = evaluate_transition_condition(trans, context=ctx)
                self.assertEqual(result.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
                status = evaluate_transition_status(trans, context=ctx)
                self.assertEqual(status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

    def test_condition_evaluates_to_true(self) -> None:
        """Conditions evaluating to True map to CONDITIONS_SATISFIED."""
        # 1. Boolean literal "True"
        trans_literal = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Literal", condition="True"
        )
        res = evaluate_transition_condition(trans_literal)
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # 2. Single variable satisfied via Mapping
        trans_var = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Variable", condition="vpn_active"
        )
        res = evaluate_transition_condition(trans_var, context={"vpn_active": True})
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # 3. Conjunction satisfied via Mapping
        trans_and = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "And",
            condition="vpn_active and admin_creds",
        )
        res = evaluate_transition_condition(trans_and, context={"vpn_active": True, "admin_creds": True})
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # 4. Complex formula with negation
        trans_complex = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Complex",
            condition="(vpn_active or lan_access) and not waf_blocked",
        )
        res = evaluate_transition_condition(
            trans_complex,
            context={"vpn_active": True, "lan_access": False, "waf_blocked": False},
        )
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # 5. Set context with known_variables
        res_set = evaluate_transition_condition(
            trans_complex,
            context={"vpn_active"},
            known_variables={"vpn_active", "lan_access", "waf_blocked"},
        )
        self.assertEqual(res_set.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # 6. Set context with closed_world=True
        res_cw = evaluate_transition_condition(
            trans_complex,
            context={"vpn_active"},
            closed_world=True,
        )
        self.assertEqual(res_cw.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

    def test_condition_evaluates_to_false(self) -> None:
        """Conditions evaluating to False map to CONDITIONS_NOT_SATISFIED."""
        # 1. Boolean literal "False"
        trans_literal = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Literal", condition="False"
        )
        res = evaluate_transition_condition(trans_literal)
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

        # 2. Single variable evaluated and found False via Mapping
        trans_var = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Variable", condition="vpn_active"
        )
        res = evaluate_transition_condition(trans_var, context={"vpn_active": False})
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

        # 3. Conjunction evaluating to False because one operand is False
        trans_and = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "And",
            condition="vpn_active and admin_creds",
        )
        res = evaluate_transition_condition(
            trans_and, context={"vpn_active": True, "admin_creds": False}
        )
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

        # 4. Negation evaluating to False because operand is True
        trans_not = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Not", condition="not waf_blocked"
        )
        res = evaluate_transition_condition(trans_not, context={"waf_blocked": True})
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

        # 5. Set context with known_variables where required variable is inactive
        res_set = evaluate_transition_condition(
            trans_var,
            context=set(),
            known_variables={"vpn_active"},
        )
        self.assertEqual(res_set.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

        # 6. Set context with closed_world=True
        res_cw = evaluate_transition_condition(
            trans_var,
            context=set(),
            closed_world=True,
        )
        self.assertEqual(res_cw.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

    def test_incomplete_evaluation_context(self) -> None:
        """Conditions that cannot be evaluated due to missing variables map to EVALUATION_INCOMPLETE."""
        trans_var = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Var", condition="vpn_active"
        )

        # 1. No context provided for variable condition
        res_none = evaluate_transition_condition(trans_var, context=None)
        self.assertEqual(res_none.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

        # 2. Empty mapping (no variables provided)
        res_empty = evaluate_transition_condition(trans_var, context={})
        self.assertEqual(res_empty.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

        # 3. Mapping with unrelated variables only
        res_unrelated = evaluate_transition_condition(trans_var, context={"other_flag": True})
        self.assertEqual(res_unrelated.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

        # 4. Partial context for compound formula
        trans_compound = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Compound",
            condition="vpn_active and admin_creds and db_port_open",
        )
        res_partial = evaluate_transition_condition(
            trans_compound, context={"vpn_active": True, "admin_creds": True}
        )
        # db_port_open is missing!
        self.assertEqual(res_partial.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

        # 5. Set context without known_variables missing a variable
        res_set_partial = evaluate_transition_condition(
            trans_compound, context={"vpn_active", "admin_creds"}
        )
        self.assertEqual(res_set_partial.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

        # 6. Set context with known_variables missing a required variable
        res_known_partial = evaluate_transition_condition(
            trans_compound,
            context={"vpn_active"},
            known_variables={"vpn_active", "admin_creds"},  # db_port_open missing from known_variables!
        )
        self.assertEqual(res_known_partial.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

    def test_invalid_condition_syntax_raises_m7_exception(self) -> None:
        """Invalid condition syntax raises ValueError from M7 without being swallowed."""
        malformed_conditions = [
            "vpn and",
            "(vpn or",
            "vpn creds",
            "def",
            "a == b",
            "func()",
            "not",
        ]
        for malformed in malformed_conditions:
            with self.subTest(condition=malformed):
                # 1. Rejected at constructor level
                with self.assertRaises(ValueError):
                    AttackTransition(
                        TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Malformed",
                        condition=malformed,
                    )
                # 2. Defense-in-depth: evaluator also rejects if somehow bypassed
                valid_trans = AttackTransition(
                    TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Valid",
                    condition="vpn",
                )
                object.__setattr__(valid_trans, "condition", malformed)
                with self.assertRaises(ValueError):
                    evaluate_transition_condition(valid_trans, context={"vpn": True})

    def test_adapter_type_errors(self) -> None:
        """Adapter raises TypeError when transition or context are not supported types."""
        with self.assertRaises(TypeError):
            evaluate_transition_condition("not_a_transition")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            evaluate_transition_condition(self.base_trans, context="invalid_context_type")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            evaluate_transition_condition(self.base_trans, known_variables="invalid_known_vars")  # type: ignore[arg-type]

    def test_context_mapping_string_value_rejected(self) -> None:
        """Mapping context with string values such as 'false' or 'true' is rejected with TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        for string_bool in ("false", "true", "False", "True", "0", "1"):
            with self.subTest(val=string_bool):
                with self.assertRaises(TypeError) as ctx:
                    evaluate_transition_condition(trans, context={"vpn_active": string_bool})  # type: ignore[dict-item]
                self.assertIn("Context mapping values must be bool instances", str(ctx.exception))

    def test_context_mapping_integer_values_rejected(self) -> None:
        """Mapping context with integer values such as 0, 1, or 42 is rejected with TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        for int_val in (0, 1, -1, 42):
            with self.subTest(val=int_val):
                with self.assertRaises(TypeError) as ctx:
                    evaluate_transition_condition(trans, context={"vpn_active": int_val})  # type: ignore[dict-item]
                self.assertIn("Context mapping values must be bool instances", str(ctx.exception))

    def test_context_mapping_none_value_rejected(self) -> None:
        """Mapping context with None as a value is rejected with TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        with self.assertRaises(TypeError) as ctx:
            evaluate_transition_condition(trans, context={"vpn_active": None})  # type: ignore[dict-item]
        self.assertIn("Context mapping values must be bool instances", str(ctx.exception))

    def test_context_mapping_non_string_key_rejected(self) -> None:
        """Mapping context with non-string keys raises TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        for bad_key in (123, True, None, (1, 2)):
            with self.subTest(key=bad_key):
                with self.assertRaises(TypeError) as ctx:
                    evaluate_transition_condition(trans, context={bad_key: True})  # type: ignore[dict-item]
                self.assertIn("Context mapping keys must be strings", str(ctx.exception))

    def test_context_set_non_string_member_rejected(self) -> None:
        """Set context containing non-string members raises TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        for bad_member in (123, True, False, None):
            with self.subTest(member=bad_member):
                with self.assertRaises(TypeError) as ctx:
                    evaluate_transition_condition(trans, context={bad_member})  # type: ignore[arg-type]
                self.assertIn("Context set members must be strings", str(ctx.exception))

    def test_context_frozenset_non_string_member_rejected(self) -> None:
        """Frozenset context containing non-string members raises TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        for bad_member in (123, True, False, None):
            with self.subTest(member=bad_member):
                with self.assertRaises(TypeError) as ctx:
                    evaluate_transition_condition(trans, context=frozenset([bad_member]))  # type: ignore[arg-type]
                self.assertIn("Context set members must be strings", str(ctx.exception))

    def test_known_variables_non_string_member_rejected(self) -> None:
        """known_variables containing non-string members raises TypeError."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        for bad_member in (123, True, False, None):
            with self.subTest(member=bad_member):
                with self.assertRaises(TypeError) as ctx:
                    evaluate_transition_condition(
                        trans, context={"vpn_active"}, known_variables={bad_member}  # type: ignore[arg-type]
                    )
                self.assertIn("known_variables members must be strings", str(ctx.exception))

    def test_valid_boolean_mapping_distinguishes_true_and_false(self) -> None:
        """Valid boolean mappings correctly distinguish True from False without coercion."""
        trans_vpn = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test", condition="vpn_active"
        )
        res_true = evaluate_transition_condition(trans_vpn, context={"vpn_active": True})
        self.assertEqual(res_true.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        res_false = evaluate_transition_condition(trans_vpn, context={"vpn_active": False})
        self.assertEqual(res_false.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

    def test_adapter_does_not_modify_original_immutable_transition(self) -> None:
        """Adapter leaves the original AttackTransition instance completely untouched."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Original",
            condition="vpn",
            evaluation_status=TransitionEvaluationStatus.NOT_EVALUATED,
        )
        evaluated = evaluate_transition_condition(trans, context={"vpn": True})

        # Original instance maintains its original evaluation_status
        self.assertEqual(trans.evaluation_status, TransitionEvaluationStatus.NOT_EVALUATED)
        # Evaluated instance has updated status
        self.assertEqual(evaluated.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        # They are distinct instances
        self.assertIsNot(trans, evaluated)

    def test_re_evaluation_produces_correct_new_result(self) -> None:
        """Successive evaluation runs produce fresh, correct AttackTransition results."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Lifecycle",
            condition="vpn and creds",
        )
        self.assertEqual(trans.evaluation_status, TransitionEvaluationStatus.NOT_EVALUATED)

        # 1. Incomplete evaluation
        stage1 = evaluate_transition_condition(trans, context={"vpn": True})
        self.assertEqual(stage1.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)

        # 2. Condition not satisfied
        stage2 = evaluate_transition_condition(stage1, context={"vpn": True, "creds": False})
        self.assertEqual(stage2.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)

        # 3. Condition satisfied
        stage3 = evaluate_transition_condition(stage2, context={"vpn": True, "creds": True})
        self.assertEqual(stage3.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)

        # All intermediate instances remain immutable and unmodified
        self.assertEqual(trans.evaluation_status, TransitionEvaluationStatus.NOT_EVALUATED)
        self.assertEqual(stage1.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)
        self.assertEqual(stage2.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)


class StatusIndependenceTests(unittest.TestCase):
    """Test suite strictly verifying orthogonal independence between evaluation_status and other fields."""

    def test_satisfied_condition_does_not_change_unverified_to_verified(self) -> None:
        """A satisfied condition must NEVER automatically transition verification_status to VERIFIED."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test",
            condition="True",
            verification_status=VerificationStatus.UNVERIFIED,
        )
        res = evaluate_transition_condition(trans)
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_SATISFIED)
        self.assertEqual(res.verification_status, VerificationStatus.UNVERIFIED)
        self.assertNotEqual(res.verification_status, VerificationStatus.VERIFIED)

    def test_false_condition_does_not_change_unverified_to_rejected(self) -> None:
        """A false condition must NEVER automatically transition verification_status to REJECTED."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test",
            condition="False",
            verification_status=VerificationStatus.UNVERIFIED,
        )
        res = evaluate_transition_condition(trans)
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED)
        self.assertEqual(res.verification_status, VerificationStatus.UNVERIFIED)
        self.assertNotEqual(res.verification_status, VerificationStatus.REJECTED)

    def test_high_confidence_does_not_set_verification_to_verified(self) -> None:
        """High confidence must NEVER automatically set verification_status to VERIFIED."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test",
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
        )
        res = evaluate_transition_condition(trans)
        self.assertEqual(res.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(res.verification_status, VerificationStatus.UNVERIFIED)

    def test_modeled_evidence_type_does_not_set_verification_to_verified(self) -> None:
        """MODELED evidence_type must NEVER automatically set verification_status to VERIFIED."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test",
            evidence_type=EvidenceType.MODELED,
            verification_status=VerificationStatus.UNVERIFIED,
        )
        res = evaluate_transition_condition(trans)
        self.assertEqual(res.evidence_type, EvidenceType.MODELED)
        self.assertEqual(res.verification_status, VerificationStatus.UNVERIFIED)

    def test_incomplete_evaluation_does_not_set_verification_to_rejected(self) -> None:
        """An incomplete evaluation must NEVER automatically set verification_status to REJECTED."""
        trans = AttackTransition(
            TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Test",
            condition="unknown_var",
            verification_status=VerificationStatus.UNVERIFIED,
        )
        res = evaluate_transition_condition(trans, context=None)
        self.assertEqual(res.evaluation_status, TransitionEvaluationStatus.EVALUATION_INCOMPLETE)
        self.assertEqual(res.verification_status, VerificationStatus.UNVERIFIED)
        self.assertNotEqual(res.verification_status, VerificationStatus.REJECTED)

    def test_evaluation_does_not_modify_confidence(self) -> None:
        """Condition evaluation must NEVER alter confidence level across any outcome."""
        for level in ConfidenceLevel:
            with self.subTest(confidence=level):
                trans = AttackTransition(
                    TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Confidence Test",
                    condition="vpn",
                    confidence=level,
                )
                res_sat = evaluate_transition_condition(trans, context={"vpn": True})
                self.assertEqual(res_sat.confidence, level)

                res_unsat = evaluate_transition_condition(trans, context={"vpn": False})
                self.assertEqual(res_unsat.confidence, level)

                res_inc = evaluate_transition_condition(trans, context=None)
                self.assertEqual(res_inc.confidence, level)

    def test_evaluation_does_not_modify_evidence_type(self) -> None:
        """Condition evaluation must NEVER alter evidence_type across any outcome."""
        for ev_type in EvidenceType:
            with self.subTest(evidence_type=ev_type):
                trans = AttackTransition(
                    TRANS1_ID, ASM_ID, AST_HOST1_ID, AST_HOST2_ID, "Evidence Type Test",
                    condition="vpn",
                    evidence_type=ev_type,
                )
                res_sat = evaluate_transition_condition(trans, context={"vpn": True})
                self.assertEqual(res_sat.evidence_type, ev_type)

                res_unsat = evaluate_transition_condition(trans, context={"vpn": False})
                self.assertEqual(res_unsat.evidence_type, ev_type)

                res_inc = evaluate_transition_condition(trans, context=None)
                self.assertEqual(res_inc.evidence_type, ev_type)


class ConditionIdentifiersHelperTests(unittest.TestCase):
    """Test suite verifying get_condition_identifiers extraction helper."""

    def test_none_returns_empty_frozenset(self) -> None:
        self.assertEqual(get_condition_identifiers(None), frozenset())

    def test_boolean_constants_return_empty_frozenset(self) -> None:
        self.assertEqual(get_condition_identifiers("True"), frozenset())
        self.assertEqual(get_condition_identifiers("False"), frozenset())
        self.assertEqual(get_condition_identifiers("True and not False"), frozenset())

    def test_variable_extraction(self) -> None:
        self.assertEqual(get_condition_identifiers("vpn"), frozenset({"vpn"}))
        self.assertEqual(
            get_condition_identifiers("(vpn or creds) and not waf_blocked"),
            frozenset({"vpn", "creds", "waf_blocked"}),
        )

    def test_invalid_syntax_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            get_condition_identifiers("vpn and")

    def test_non_string_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            get_condition_identifiers(123)  # type: ignore[arg-type]


class MilestoneRegressionTests(unittest.TestCase):
    """Test suite verifying that M8.4 additions introduce zero regressions into M1-M8.3."""

    def test_m8_1_enums_regression(self) -> None:
        self.assertEqual(EvidenceType.OBSERVED.value, "observed")
        self.assertEqual(TransitionEvaluationStatus.NOT_EVALUATED.value, "not_evaluated")
        self.assertEqual(VerificationStatus.UNVERIFIED.value, "unverified")
        self.assertEqual(ConfidenceLevel.MEDIUM.value, "medium")
        self.assertEqual(AuthenticationMode.AUTHENTICATED.value, "authenticated")

    def test_m8_2_m8_3_models_regression(self) -> None:
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        asm = Assessment(ASM_ID, "Audit", ("corp",), "alice", now)
        asset = Asset(AST_HOST1_ID, ASM_ID, "host", "Host")
        host = Host(HOST1_ID, ASM_ID, AST_HOST1_ID, "host1")
        svc = Service(SVC1_ID, ASM_ID, AST_SVC1_ID, HOST1_ID, "http", "tcp", 80)
        evi = Evidence(EV1_ID, ASM_ID, "scan", now, DIGEST_1, "ref/1")
        obs = Observation(OBS1_ID, ASM_ID, AST_HOST1_ID, "scan", "val", "tool", now,
                          AuthenticationMode.UNAUTHENTICATED, ConfidenceLevel.HIGH)
        fnd = Finding(FND1_ID, ASM_ID, (AST_HOST1_ID,), "T", "E", EvidenceType.OBSERVED,
                      ConfidenceLevel.HIGH, VerificationStatus.VERIFIED, now, (OBS1_ID,), (EV1_ID,))

        # Backward compatible validate_security_records without transitions
        validate_security_records(
            assessment=asm,
            assets=[asset, Asset(AST_SVC1_ID, ASM_ID, "service", "Svc")],
            hosts=[host],
            services=[svc],
            observations=[obs],
            evidence=[evi],
            findings=[fnd],
        )

    def test_existing_m7_condition_evaluation_regression(self) -> None:
        self.assertTrue(evaluate_condition(None))
        self.assertTrue(evaluate_condition("vpn", frozenset({"vpn"})))
        self.assertFalse(evaluate_condition("vpn", frozenset()))
        validate_condition_syntax("a and b or not c")


if __name__ == "__main__":
    unittest.main()
