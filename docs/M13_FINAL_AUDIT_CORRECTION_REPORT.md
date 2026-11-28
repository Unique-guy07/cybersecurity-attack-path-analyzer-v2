# M13 Final Audit Correction Report

**Reference Audit:** `docs/M13_INDEPENDENT_FINAL_AUDIT_REPORT.md`
**Status:** Corrections implemented and verified; **ready for second independent audit** (not yet approved by independent audit).

---

## 1. Audit Findings and Corrections

| Audit Finding | Severity | Root Cause | Correction Implemented |
|---|---|---|---|
| **CRITICAL-1:** Numeric Scenario aggregation | Critical | `score_attack_path()` set `diagnostic_only=False` when exact `SCENARIO` components existed for every hop, producing numeric bounds (`56.25..56.25`) eligible for `scenario_maxima` and `prioritize_risks()`. | `RiskView.SCENARIO` now unconditionally sets `diagnostic_only=True` and `hop_requires_component=False`. Even when exact `SCENARIO` components are supplied for every hop, no numeric aggregation occurs. |
| **HIGH-2:** Unvalidated component score metadata | High | `transition_scores` mapping branch copied the dict without validation; iterable branch checked only `subject_type`. Mismatched `assessment_id`, `subject_id`, `context_asset_id`, `endpoint_role`, `projection_granularity`, or `score_view` was accepted. | Added `_validate_path_component_score()` invoked for every entry in both `Mapping` and `Iterable` `transition_scores` inputs and again on every resolved hop component. |
| **MEDIUM-3:** Normative specification status & Scenario rule inconsistency | Medium | `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` still stated "Proposed specification" / "Revision 7 is not assumed approved", and both docs had wording permitting numeric `SCENARIO` when all-hop `SCENARIO` components existed. | Reconciled `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` and `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` so both identify Revision 7 as approved (preserving Revision 6 history) and state unconditionally that `SCENARIO` paths are always diagnostic-only. |
| **LOW-4:** Missing regression coverage for adversarial Scenario & metadata mismatch | Low | `PathViewRevision7Tests` had 16 tests without an exact-`SCENARIO`-components test or mapping/iterable metadata mismatch tests. | Added `test_path_exact_scenario_components_remain_diagnostic_only` and `test_path_component_validation_rejects_mismatched_metadata_mapping_and_iterable` to `PathViewRevision7Tests`. |

---

## 2. Exact Source Files and Functions Modified

- `src/attack_path_analyzer/risk_scoring/scoring.py`:
  - Added `_validate_path_component_score()`
  - Updated `score_attack_path()`
- `tests/test_m13_risk_scoring.py`:
  - Added 2 new regression tests in `PathViewRevision7Tests` (18 total in `PathViewRevision7Tests`; 106 total in `tests/test_m13_risk_scoring.py`)
- `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md`, `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md`, `docs/M13_IMPLEMENTATION_REPORT.md`, `docs/M13_CORRECTION_REPORT.md`, `docs/M13_FINAL_VERIFICATION_REPORT.md`, `README.md`: reconciled Revision 7 status, Scenario diagnostic-only rule, component validation contract, and test counts.

---

## 3. Component Identity Validation Rules

`_validate_path_component_score()` validates every entry in `transition_scores` (both `Mapping` and `Iterable` forms) and every resolved hop component:

1. Entry must be a `RiskScore` with `subject_type == "transition"` (`InconsistentEndpointMappingError`).
2. `assessment_id == path.assessment_id` (`CrossAssessmentScoreError`).
3. `endpoint_role == "target"` (`InconsistentEndpointMappingError`).
4. `projection_granularity` matches `projection.granularity.value` whenever both are non-`None` (`InconsistentEndpointMappingError`).
5. For `Mapping` inputs and hop lookups, the 3-tuple key `(subject_id, context_asset_id, score_view)` must match `score.subject_id`, `score.context_asset_id`, and `score.score_view.value` (`InconsistentEndpointMappingError`).

---

## 4. Scenario Diagnostic-Only Behaviour

- Any path with at least one `EvidenceType.MODELED` representative transition and no `VerificationStatus.REJECTED` representative is classified as `RiskView.SCENARIO` with `diagnostic_only=True`.
- Regardless of whether `transition_scores` supplies exact `SCENARIO` component scores for some or all hops:
  - `technical_score_min = None`, `technical_score_max = None`
  - `business_score_min = None`, `business_score_max = None`
  - `technical_score_status = RiskScoreStatus.UNAVAILABLE`, `technical_risk_band = RiskBand.UNAVAILABLE`
  - `numeric_result_kind = "unavailable"`, `verification_status = VerificationStatus.UNVERIFIED`, `accepted_eligible = False`
  - `component_score_ids = ()`, `route_transition_ids` retains all representative IDs, `uncertainty_flags` retains `"diagnostic_only"` and per-hop `path_state:...` tags.
- `prioritize_risks(..., view=RiskView.SCENARIO)` returns `()` and `build_assessment_risk_summary()` places the record in `scenario_maxima[0].excluded_score_ids` with `maximum=None`.

---

## 5. New Regression Test Names

1. `PathViewRevision7Tests.test_path_exact_scenario_components_remain_diagnostic_only`
2. `PathViewRevision7Tests.test_path_component_validation_rejects_mismatched_metadata_mapping_and_iterable`

---

## 6. Verification Summary

- **Dedicated M13 test suite:** `106` passed, `0` failures, `0` errors, `0` skipped (exit code `0`).
- **Targeted `PathViewRevision7Tests`:** `18` passed, `0` failures, `0` errors, `0` skipped (exit code `0`).
- **Full project test suite (`PYTHONPATH=src`):** `1,231` passed, `0` failures, `0` errors, `0` skipped (exit code `0`).
- **Compilation (`python -m compileall -q main.py src tests`):** clean, exit code `0`.
- **CLI smoke (`python main.py --help`):** exit code `0`.
- **Reporting & serialization smoke (`tests.test_reporting`, `tests.test_security_serialization`):** `92` passed, `0` failures, `0` errors, `0` skipped (exit code `0`).
- **Whitespace check (`git diff --check`):** clean, exit code `0` (existing LF/CRLF warning on `graph_projection.py` only).

---

## 7. M8–M12 Preservation and Remaining Limitations

- Zero M8–M12 source or test files were modified; all 1,125 non-M13 tests pass unchanged.
- `TraceableAttackPath.path_verified` remains `False` in M12 (`ACCEPTED` path risk is never emitted); M14 remains unimplemented; `score_transition()` contracts were not modified.
