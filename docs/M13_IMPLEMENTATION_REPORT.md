# Milestone 13 (M13) Implementation and Verification Report

> Correction-pass results and the authoritative final traceability are in
> `docs/M13_CORRECTION_REPORT.md` and `docs/M13_FINAL_VERIFICATION_REPORT.md`.

## 1. Executive Summary and Scope

Milestone 13 (Risk Scoring and Prioritization) provides a complete, deterministic, and evidence-backed risk analysis engine for the attack path analyzer. It translates M8 graph projections, M9 network discovery observations, M10 host assessment inventory, M11 vulnerability findings, and M12 attack transitions/paths into rigorous technical and business risk scores across seven mutually exclusive lifecycle risk views:
`accepted`, `potential_unverified`, `potential_incomplete`, `structural`, `blocked`, `scenario`, and `rejected`.

The implementation is strictly additive and contained within `src/attack_path_analyzer/risk_scoring/`. It preserves all M8–M12 source contracts, data models, and behavioral invariants without regression or modification.

---

## 2. Requirement-to-Implementation Traceability Matrix

| Requirement | Section | Implemented In | Test Coverage | Status |
|---|---|---|---|---|
| **Architecture & Immutability** | §§1.1–1.3, 5.1 | `models.py`, `errors.py` | `M13FoundationTests`, `test_all_models_round_trip` | **Satisfied** |
| **Projection & Endpoint Resolution** | §§2.1–2.5 | `resolver.py` | P01–P15 (`test_P01` to `test_P15`) | **Satisfied** |
| **Finding & Route Lifecycle** | §§3.1–3.7 | `scoring.py` (`score_finding`) | F01–F17 (`test_F01` to `test_F17`) | **Satisfied** |
| **Route Isolation Scenarios 1–6** | §§3.3, 3.3.1, 3.7 | `scoring.py` (`score_finding`) | F18–F23 (`test_F18` to `test_F23`) | **Satisfied** |
| **Transition Scoring & Roles** | §8.2 | `scoring.py` (`score_transition`) | `test_transition_source_and_target_roles`, `test_transition_evaluation_statuses` | **Satisfied** |
| **Path Bottleneck Arithmetic & Rounding** | §§4.1–4.1.1 | `scoring.py` (`score_attack_path`) | N08–N10, N13 (`test_N08_N09`, `test_N13`) | **Satisfied** |
| **Path Component Fallback Provenance** | §4.2 | `scoring.py` (`score_attack_path`) | P14 (`test_P14_path_component_view_composition_and_fallback_rules`) | **Satisfied** |
| **Business Impact Inputs & Conflicts** | §5.2 | `scoring.py`, `aggregation.py` | N06 (`test_N06_duplicate_business_impact_records_fail`) | **Satisfied** |
| **Canonical JSON & Versioned Envelopes** | §§6.1–6.2 | `canonical.py`, `serialization.py` | S01–S08 (`test_S01_to_S08`, `test_canonical_*`) | **Satisfied** |
| **Content Hashing & Identity Mutation** | §6.3 | `canonical.py`, `serialization.py` | H01–H09 (`test_H01_to_H08`, `test_H09`) | **Satisfied** |
| **Coverage Evaluation & Precedence** | §§7.1–7.3 | `coverage.py` (`evaluate_coverage`) | C01–C12 (`test_C01` to `test_C12`) | **Satisfied** |
| **Assessment Risk Summary & Dual Index** | §8.4 | `aggregation.py` (`build_assessment_risk_summary`) | N11, N12, N14, N15 (`test_N11`, `test_N14`, `test_N15`) | **Satisfied** |
| **Risk Prioritization Policy** | §8.5 | `aggregation.py` (`prioritize_risks`) | N01, N05, N07 (`test_N01_N05`, `test_N07`) | **Satisfied** |

---

## 3. Detailed Architectural Verifications

### 3.1 Route Isolation and Invalid Support Invariants (Scenarios 1–6)
- **Scenario 1 (Valid unverified route + invalid verified route / F18)**: Verified that `potential_unverified` contains only the valid unverified route in `route_transition_ids` and support partitions. The invalid route is strictly excluded from positive views and appears exclusively in `potential_incomplete` with `invalid_support_record_ids`. `accepted` is not emitted.
- **Scenario 2 (Valid verified + valid unverified + invalid route / F19)**: Verified that `accepted` contains only the verified route; `potential_unverified` contains both valid routes with `has_mixed_verification = True`; the invalid route is strictly excluded and quarantined in `potential_incomplete`.
- **Scenario 3 (Multiple routes sharing invalid support / F20)**: Verified that all routes requiring the shared invalid support are excluded from positive views and emit `potential_incomplete`. An independent valid route emits its positive score uncontaminated.
- **Scenario 4 (Finding directly requires invalid support / F21)**: Verified that when a Finding directly requires invalid observation/evidence support, only `potential_incomplete` is emitted with reason `invalid_required_support`, no positive view is emitted, and all dependent transitions fail closed.
- **Scenario 5 (Exclusive rejected Finding invalid support / F22)**: Verified that invalid support belonging exclusively to a rejected Finding remains quarantined in rejected diagnostic provenance and does not contaminate independent valid findings or routes.
- **Scenario 6 (Independent valid unverified route unaffected by incomplete route / F23)**: Verified that `potential_unverified` is emitted from an independent valid route without contamination from an unrelated incomplete route.

### 3.2 Dual Internal Indexing & Public Contract (§8.4)
- Public API accepts `transition_scores: Iterable[RiskScore]`.
- Constructs internal 4-field endpoint index `(transition_id, endpoint_role, context_asset_id, score_view)`.
- Constructs internal 3-field path-facing target index `(transition_id, target_asset_id, score_view)`.
- Validates endpoint integrity against projection; raises `DuplicateIdError` on duplicate keys and `InconsistentEndpointMappingError` on conflicting scores or target context mismatches.
- Validates duplicate business impact records with `DuplicateBusinessImpactError`.

### 3.3 Bottleneck Arithmetic and Length-Factor Penalty (§§4.1–4.1.1)
- Recreates the exact Section 4.1.1 three-hop example:
  - Raw bottleneck: $5.208333...$
  - Outward rounded technical interval: $[5.20, 5.21]$
  - Business interval with $I=0.80$: $[4.16, 4.17]$
- Length penalty: $L = 1 / (1 + \lambda(H-1))$ applied correctly where $H$ is the number of hops.
- Fail-closed behavior on missing or invalid representative path component support raises `MissingPathComponentViewError` with reason `invalid_required_support`.

### 3.4 Coverage Precedence and Proof (§§7.1–7.3)
- Adheres to the strict rule that M8–M12 bundles lack completion proof by default and cannot fabricate `assessed_clean`.
- Correctly evaluates precedence: `UNASSESSED`, `ASSESSMENT_INCOMPLETE`, `ASSESSED_CLEAN`, and `ASSESSED_WITH_RISK`.

---

## 4. Package Artifacts and Source Inventory

The M13 implementation is contained within the following files:
- `src/attack_path_analyzer/risk_scoring/__init__.py`: Public package entry point exposing all models, errors, scoring functions, aggregators, serializers, and resolvers.
- `src/attack_path_analyzer/risk_scoring/models.py`: Immutable dataclasses and enums (`RiskScore`, `RiskDimension`, `SupportPartitions`, `ScoredMaxSummary`, `AssetRiskSummary`, `AssessmentRiskSummary`, `BusinessImpactInput`, `RiskScoringPolicy`, `CoverageEvaluation`, `RiskView`, `RiskScoreStatus`, `CoverageStatus`, `RiskBand`).
- `src/attack_path_analyzer/risk_scoring/errors.py`: Domain exception hierarchy for risk scoring, projection mapping, duplicates, and missing components.
- `src/attack_path_analyzer/risk_scoring/canonical.py`: Deterministic canonical value transformation and hashing utilities.
- `src/attack_path_analyzer/risk_scoring/resolver.py`: Fail-closed projection and endpoint resolution for HOST and SERVICE granularities.
- `src/attack_path_analyzer/risk_scoring/scoring.py`: Core scoring implementations for findings (`score_finding`), transitions (`score_transition`), and attack paths (`score_attack_path`).
- `src/attack_path_analyzer/risk_scoring/aggregation.py`: Assessment summary aggregation (`build_assessment_risk_summary`) and multi-key risk ranking (`prioritize_risks`).
- `src/attack_path_analyzer/risk_scoring/coverage.py`: Coverage state evaluation (`evaluate_coverage`).
- `src/attack_path_analyzer/risk_scoring/serialization.py`: Canonical JSON encoding and versioned envelope serialization/deserialization.
- `tests/test_m13_risk_scoring.py`: Comprehensive test suite (88 tests in the historical Revision 6 baseline; expanded to 108 tests including 20 Revision 7 path tests — see Section 8).

---

## 5. Test Execution and Verification Results

### 5.0 Baseline and Correction History

The repository test suite evolved across distinct, verifiable milestones:
- **1,125 tests**: Completed Milestone 12 (M12) baseline (1,125 passed, 0 failures, 0 errors).
- **1,162 tests**: Intermediate baseline with initial M13 foundation tests ($1,125 + 37$).
- **1,211 tests**: Pre-correction M13 test state ($1,125 + 86$ discovered; 1,202 passed, 0 failures, 9 fixture errors).
- **1,213 tests**: Final M13 correction verification ($1,125 + 88$ discovered; 1,213 passed, 0 failures, 0 errors, 0 skipped).

### 5.1 Historical Revision 6 Verification Summary (Superseded by Section 8)

| Metric | M13 Unit Test Suite | Full Repository Test Suite |
|---|---:|---:|
| **Tests Discovered** | **88** | **1,213** |
| **Tests Executed** | **88** | **1,213** |
| **Tests Passed** | **88** | **1,213** |
| **Failures** | **0** | **0** |
| **Errors** | **0** | **0** |
| **Skipped** | **0** | **0** |

#### Detailed Execution Metrics:
- **M13 Unit Test Suite ([tests/test_m13_risk_scoring.py](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/tests/test_m13_risk_scoring.py))**:
  - Discovered: `88` tests
  - Executed: `88` tests
  - Passed: `88` tests
  - Failed: `0`
  - Errors: `0`
  - Skipped: `0`
  - Execution time: `~0.049s`

- **Full Repository Test Suite**:
  - Baseline before M13 expansion (completed M12 baseline): `1,125` tests
  - Pre-correction M13 test state: `1,211` tests (1,202 passed, 9 fixture errors)
  - Final full repository test execution: `1,213` tests ($1,125 + 88$)
  - Discovered: `1,213` tests
  - Executed: `1,213` tests
  - Passed: `1,213` tests
  - Failed: `0`
  - Errors: `0`
  - Skipped: `0`
  - Execution time: `~1.19s`

- **Python Bytecode Compilation**:
  - Successfully compiled all 94 Python source and test files across the repository (`python -c "import py_compile, glob; ..."`).

- **Whitespace & Formatting Check**:
  - `git diff --check`: Clean (0 errors, 0 trailing whitespace).

- **Preservation of Existing Milestones**:
  - Confirmed 0 modifications to M8–M12 implementation files (`security_models.py`, `security_serialization.py`, `graph_projection.py`, `traversal.py`, `attack_transitions/`, `vulnerability/`, `host_assessment/`).
  - No existing acceptance assertions were weakened or removed.

---

## 6. Compatibility and Limitations

1. **Evidence Zero-Confidence Attribution**: In accordance with the approved architecture plan, Observation records contribute to confidence assessment, while Evidence records provide source lineage and traceability without establishing numerical confidence or verification promotion.
2. **Path Verification Boundary:** In accordance with M12 model constraints, `TraceableAttackPath.path_verified` remains strictly `False` until a future end-to-end verification extension is introduced. Consequently, paths cannot qualify for the `accepted` view. Depending on their evaluation status, verification status, and provenance, paths may be represented through `potential_unverified`, `potential_incomplete`, `structural`, `blocked`, `scenario`, or `rejected` views. The absence of path-level verification does not eliminate the `scenario` or `rejected` views.
3. **Collector Proof Requirement**: Real-world bundles lacking cryptographic or formal completion proof cannot fabricate `assessed_clean`; coverage evaluates conservative incompleteness unless explicit proof is provided.

---

## 7. Final Acceptance Verdict

**`M13 CORRECTIONS COMPLETE — ALL ACCEPTANCE CRITERIA SATISFIED`**

All requirements from `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` have been fully implemented, verified, and regression-tested. Zero failures or errors remain across the entire test suite.

---

## 8. Revision 7 Path-View Addendum (`m13-v2`)

Following owner approval of `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` (§10) and `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` (Revision 7), `score_attack_path()` and `build_assessment_risk_summary()` were updated to `calculation_version="m13-v2"`:

- **Primary view precedence:** `REJECTED > SCENARIO > BLOCKED > STRUCTURAL > POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED` derived from representative transition states (`ACCEPTED` remains ineligible while `path_verified=False`).
- **Diagnostic-only vs. numeric path composition (Approach B):** Numeric bottleneck aggregation runs only for all-satisfied `POTENTIAL_UNVERIFIED` (with verified `ACCEPTED` fallback), all-blocked `BLOCKED`, and all-incomplete `POTENTIAL_INCOMPLETE` paths. `STRUCTURAL`, `SCENARIO` (always diagnostic-only, even when exact `SCENARIO` component scores exist), mixed `BLOCKED`, mixed `POTENTIAL_INCOMPLETE`, and `REJECTED` paths emit diagnostic-only records (`None..None` bounds, `UNAVAILABLE` or `INELIGIBLE` status/band, `diagnostic_only` and per-hop `path_state:...` tags in `uncertainty_flags`). Component score inputs (both mapping and iterable) are validated for `assessment_id`, `subject_type`, `subject_id`, `context_asset_id`, `endpoint_role`, `projection_granularity`, and `score_view`.
- **Rejected multi-hop & provenance:** `REJECTED` paths require `REJECTED` component scores only for actually rejected representatives, set `technical_score_status=INELIGIBLE`, `technical_risk_band=INELIGIBLE`, `numeric_result_kind="ineligible"`, and `verification_status=REJECTED`. Rejected alternative IDs are recorded in `rejected_route_ids` while `source_content_digest(path)` preserves content-bound identity.
- **M14 logical-path contract:** M14 must group path scores by `(assessment_id, path_id)` and never count multiple diagnostic/view records for one logical path as independent attacks.
- **Revision 7 verification (superseding historical Revision 6 counts above):** `108` M13 tests passed (`20` Revision 7 `PathViewRevision7Tests`), `1,233` full-suite tests passed (`0` failures, `0` errors, `0` skipped); see `docs/M13_FINAL_AUDIT_CORRECTION_REPORT.md` and `docs/M13_FINAL_DOCUMENTATION_CORRECTION_REPORT.md`.
