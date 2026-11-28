# M13 Sonnet Work Audit and Verification Report

**Authoritative Specification:** `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` (Approved Revision 6)\
**Target Repository:** `D:\VIT SYLLABUS\SY\Sem 3\DM\cybersecurity-attack-path-analyzer-v2`\
**Milestone:** M13 — Risk Scoring and Prioritization\
**Audit Date:** 2026-11-17\
**Overall Verdict:** `SONNET CHANGES PARTIALLY APPROVED — CORRECTIONS REQUIRED`

---

## Executive Summary

An independent source-level and execution audit was performed on the modifications introduced by the previous agent (Sonnet) before its session quota was exhausted.

Sonnet attempted to address four defect areas:
1. Strict boolean validation in coverage evaluation (`coverage.py`).
2. Finding lifecycle view isolation condition (`scoring.py`).
3. Rejected Finding invalid-support quarantine (`scoring.py`).
4. Score identity hashing (`scoring.py`).

### Summary of Audit Findings

| Item | Focus Area | Status | Key Findings |
|---|---|---|---|
| **Correction A** | Strict boolean in `coverage.py` | **APPROVED** | Strict `isinstance(..., bool)` validation implemented cleanly before classification. All 9 corresponding regression tests (`test_CF01`–`test_CF09`) pass. |
| **Correction B** | Finding lifecycle in `scoring.py` | **APPROVED IN PRINCIPLE** | Correctly restricted `potential_unverified` to `valid_unverified_routes`. Eliminates erroneous `potential_unverified` emissions when only verified and incomplete routes coexist. However, Sonnet's 3 regression tests (`test_CD01`–`test_CD03`) failed due to incorrect test helper signatures. |
| **Correction C** | Rejected Finding support in `scoring.py` | **FLAWED & INCOMPLETE** | Quarantined invalid support IDs from `all_invalid`, but failed to handle lifecycle classification when a transition links to a rejected finding: (a) if the *only* linked finding is rejected, the transition illegally emits positive `POTENTIAL_UNVERIFIED` risk; (b) if a transition links to both a verified finding and a rejected finding, the rejected finding prevents `ACCEPTED` from emitting. Furthermore, Sonnet's 2 regression tests (`test_CE01`, `test_CE02`) crashed with `TypeError`. |
| **Correction D** | Score identity in `scoring.py` & `aggregation.py` | **INCOMPLETE** | Added `source_content_digests` to `_build_score()`, but omitted `source_record_ids`, endpoint mapping metadata, and component score/view mappings. Did not touch `aggregation.py`, where `AssetRiskSummary` and `AssessmentRiskSummary` identities still omit source digests. All 4 regression tests (`test_CB01`–`test_CB04`) crashed with `TypeError`. |
| **Regression Tests** | `tests/test_m13_risk_scoring.py` | **FAILING (9 ERRORS)** | 18 tests added. 9 passed, 9 crashed with `TypeError` (`make_finding()` missing argument, `Finding` unexpected `record_id`, `GraphProjection` invalid constructor call). Process exit code: **1**. |

---

## 1. Files Modified by Sonnet

Inspection of the working tree (`git status --short`, file modification timestamps, and code history) identified the following modified and unmodified components:

### A. Files Modified by Sonnet
1. `src/attack_path_analyzer/risk_scoring/coverage.py` (Timestamp: 2026-11-17 22:28:50)
2. `src/attack_path_analyzer/risk_scoring/scoring.py` (Timestamp: 2026-11-17 22:29:43)
3. `tests/test_m13_risk_scoring.py` (Timestamp: 2026-11-17 22:33:34)

### B. M13 Files Unmodified by Sonnet (Baseline implementation preserved)
- `src/attack_path_analyzer/risk_scoring/__init__.py`
- `src/attack_path_analyzer/risk_scoring/models.py`
- `src/attack_path_analyzer/risk_scoring/errors.py`
- `src/attack_path_analyzer/risk_scoring/canonical.py`
- `src/attack_path_analyzer/risk_scoring/resolver.py`
- `src/attack_path_analyzer/risk_scoring/aggregation.py`
- `src/attack_path_analyzer/risk_scoring/serialization.py`

### C. M8–M12 Source Files
- No M8–M12 source files were modified by Sonnet.
- Working tree diffs on M1–M12 files (`README.md`, `docs/algorithms.md`, `graph_projection.py`, `traversal.py`) pre-existed Sonnet's session from prior integration tasks.

---

## 2. Exact Diff Summary

### 1. `src/attack_path_analyzer/risk_scoring/coverage.py`
```diff
--- a/src/attack_path_analyzer/risk_scoring/coverage.py
+++ b/src/attack_path_analyzer/risk_scoring/coverage.py
@@ -47,3 +47,5 @@ class CoverageEvaluation:
-        if not isinstance(self.collector_completion_proven, bool):
-            object.__setattr__(self, "collector_completion_proven", bool(self.collector_completion_proven))
+        if not isinstance(self.collector_completion_proven, bool):
+            raise TypeError(
+                f"collector_completion_proven must be a strict bool, got {type(self.collector_completion_proven).__name__!r}"
+            )
@@ -66,1 +68,13 @@ def evaluate_coverage(
-    """Evaluate coverage state for an asset according to Sections 7.2 and 7.3."""
+    """Evaluate coverage state for an asset according to Sections 7.2 and 7.3.
+
+    ``collector_completion_proven`` must be a strict :class:`bool`.  Passing any
+    truthy non-bool value (e.g. ``1``, ``"true"``, a non-empty dict) is a caller
+    error and raises :class:`TypeError` so that mis-typed inputs are caught
+    immediately rather than silently promoting coverage status.
+    """
+    if not isinstance(collector_completion_proven, bool):
+        raise TypeError(
+            f"collector_completion_proven must be a strict bool, got "
+            f"{type(collector_completion_proven).__name__!r}"
+        )
```

### 2. `src/attack_path_analyzer/risk_scoring/scoring.py`
```diff
--- a/src/attack_path_analyzer/risk_scoring/scoring.py
+++ b/src/attack_path_analyzer/risk_scoring/scoring.py
@@ -479,0 +479,4 @@ def _build_score(
+        # Source-content digests bind the score ID to the specific record content:
+        # any mutation to a source record (asset, finding, observation, etc.) will
+        # change these digests and therefore produce a different score ID (§6.3).
+        "source_content_digests": sorted(src_digests),
@@ -846,3 +849,4 @@ def score_finding(
     # Sub-case 3b: Potential unverified view
-    # Non-rejected satisfied routes with valid support closure (both verified and unverified)
+    # Emit only when there are valid unverified routes whose required support closure is valid.
+    # A valid verified route that co-exists with invalid/incomplete routes does NOT trigger this
+    # view — invalid-support routes belong exclusively in potential_incomplete.
     all_valid_satisfied = valid_verified_routes + valid_unverified_routes
-    if valid_unverified_routes or (valid_verified_routes and (invalid_routes or incomplete_eval_routes)):
+    if valid_unverified_routes:
@@ -1202,10 +1206,13 @@ def score_transition(
             if f.verification_status == VerificationStatus.REJECTED:
                 has_rejected_finding = True
-            # Check finding's own support
-            f_inv, _, _ = _check_support_records(
-                assessment_id,
-                f.subject_asset_ids,
-                f.supporting_observation_ids,
-                f.evidence_ids,
-                obs_map,
-                ev_map,
-            )
-            finding_inv_ids.extend(f_inv)
+            # Only accumulate invalid support from non-rejected findings.
+            # A rejected finding's invalid support is quarantined: it must not
+            # contaminate an independent valid transition route (Section 3.3 / F22).
+            if f.verification_status != VerificationStatus.REJECTED:
+                f_inv, _, _ = _check_support_records(
+                    assessment_id,
+                    f.subject_asset_ids,
+                    f.supporting_observation_ids,
+                    f.evidence_ids,
+                    obs_map,
+                    ev_map,
+                )
+                finding_inv_ids.extend(f_inv)
```

### 3. `tests/test_m13_risk_scoring.py`
Appended class `CorrectionRegressionTests(M13BaseTestCase)` containing 18 test methods (lines 2505–2968).

---

## 3. Detailed Audit of Sonnet's Four Claimed Corrections

### Correction A — Strict Boolean Validation (`coverage.py`)
- **Specification:** Plan §7.2, §7.3. `collector_completion_proven` is a strict boolean proof of collector completion; M13 must fail closed and never allow truthy coercion.
- **Audit Findings:**
  1. `CoverageEvaluation.__post_init__` verifies `isinstance(self.collector_completion_proven, bool)` and raises `TypeError`.
  2. `evaluate_coverage` verifies `isinstance(collector_completion_proven, bool)` at function entry and raises `TypeError`.
  3. Strict booleans `True` and `False` are accepted and preserve existing behavior.
  4. Non-boolean values (`"true"`, `"false"`, `1`, `0`, `None`, `{...}`) are strictly rejected with `TypeError` before coverage classification.
  5. API compatibility is preserved across all callers.
- **Test Evidence:** All 9 regression tests (`test_CF01`–`test_CF09`) passed.
- **Verdict:** **APPROVED**.

---

### Correction B — Finding Lifecycle Condition (`score_finding`)
- **Specification:** Plan §3.3, §3.3.1 (Scenarios 1–6), §3.5.
  - Section 3.3 explicitly specifies:
    > "`potential_unverified`: emitted when at least one non-rejected route is satisfied but unverified, provided its required support closure is valid... A route with invalid required Observation/Evidence support must never appear in a positive `potential_unverified` record."
    > "Similarly, for one verified satisfied route and one incomplete route with invalid support, `score_finding()` returns two distinct records: 1. An `accepted` record... 2. A `potential_incomplete` record... (no potential_unverified)."
- **Audit Findings:**
  - Prior condition:
    `if valid_unverified_routes or (valid_verified_routes and (invalid_routes or incomplete_eval_routes)):`
    When a finding had one valid verified route and one invalid-support route, the right-hand term evaluated to `True`, illegally emitting a positive `potential_unverified` score containing the verified route alongside the incomplete record.
  - Sonnet's replacement:
    `if valid_unverified_routes:`
  - Combinatorial verification:
    1. *Valid verified route only:* Emits `[ACCEPTED]`. No `potential_unverified`. Correct.
    2. *Valid unverified route only:* Emits `[POTENTIAL_UNVERIFIED]`. Correct.
    3. *Valid verified + valid unverified:* Emits `[ACCEPTED, POTENTIAL_UNVERIFIED]`. Correct.
    4. *Valid verified + invalid-support route:* Emits `[ACCEPTED, POTENTIAL_INCOMPLETE]`. No spurious `potential_unverified`. Correct.
    5. *Valid verified + incomplete route:* Emits `[ACCEPTED, POTENTIAL_INCOMPLETE]`. Correct.
    6. *Valid unverified + invalid-support route:* Emits `[POTENTIAL_UNVERIFIED, POTENTIAL_INCOMPLETE]`. Correct (Scenario 6).
    7. *Unverified finding + verified transition:* In `scoring.py`, `r["is_unverified"]` evaluates to `True` (because `finding.verification_status == UNVERIFIED`), so `valid_unverified_routes` is populated and `[POTENTIAL_UNVERIFIED]` is correctly emitted without `ACCEPTED`. Correct (§3.5).
- **Verdict:** **APPROVED IN PRINCIPLE** (Code logic is correct; however, Sonnet's unit tests failed due to mock/helper errors).

---

### Correction C — Rejected Finding Support Quarantine (`score_transition`)
- **Specification:** Plan §3.3 (Rule 4), §3.7 (Complete Transition Lifecycle Matrix).
  - Rule 4: "A rejected Finding (`verification_status == REJECTED`) never supports positive risk. If invalid support belongs exclusively to a rejected Finding, that invalid support remains strictly quarantined within that rejected Finding's diagnostic provenance... It does not contaminate an independent valid Finding or transition route."
  - §3.7 Table: "rejected lifecycle records and support owned exclusively by them are excluded from positive scoring; a rejected transition remains a rejected diagnostic and a rejected Finding cannot support acceptance; invalid support belonging exclusively to a rejected Finding remains quarantined in rejected diagnostic provenance and does not contaminate an independent valid route... rejection is terminal for that Finding/Transition; valid support cannot bypass it."
- **Audit Findings — Critical Flaws in Sonnet's Implementation:**
  1. **Positive Risk Emitted for Transition with Only Rejected Findings:**
     In `score_transition()`:
     ```python
     all_findings_verified = bool(linked_findings) and all(
         f.verification_status == VerificationStatus.VERIFIED for f in linked_findings
     )
     is_verified_route = (
         transition.verification_status == VerificationStatus.VERIFIED
         and (all_findings_verified or not linked_findings)
         and not has_rejected_finding
     )
     ```
     When a transition's *only* linked finding is `REJECTED`:
     `has_rejected_finding == True` -> `is_verified_route = False`.
     The code then executes:
     ```python
     if eval_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED:
         if is_verified_route:
             # emits ACCEPTED
         else:
             # EMITS POTENTIAL_UNVERIFIED!
     ```
     **This illegally emits `RiskView.POTENTIAL_UNVERIFIED` (a positive risk score!) for a transition whose only finding is REJECTED.** A rejected finding must NEVER support positive risk. If all linked findings are rejected, the transition must emit a `REJECTED` diagnostic record (similar to Sub-case 3f in `score_finding`), never `POTENTIAL_UNVERIFIED`.
  2. **Contamination of Coexisting Verified Findings:**
     If a transition links to `[f_verified, f_rejected]`:
     Because of `and not has_rejected_finding`, `is_verified_route` is forced to `False`. The valid, verified finding is prevented from producing `ACCEPTED`! The rejected finding contaminated the valid route, violating Rule 4.
  3. **Broken Test Fixtures:**
     Both of Sonnet's regression tests (`test_CE01`, `test_CE02`) crashed with:
     `TypeError: GraphProjection.__init__() got an unexpected keyword argument 'assessment_id'`.
- **Verdict:** **FLAWED & INCOMPLETE — REQUIRES CORRECTION**.

---

### Correction D — Score Identity Hashing (`scoring.py`, `aggregation.py`)
- **Specification:** Plan §6.3 (Digests and score IDs).
  - Score identity payload must include: `calculation_version`, `policy_digest`, `as_of`, complete API context, source record IDs, source content digests, dimensions, lifecycle view, per-view confidence and verification, route ID partitions, mapping IDs, component score IDs, view mappings, and business impact digest.
  - Summary identities: "Asset and assessment summaries include every source digest consulted for maxima, coverage, mapping, provenance, and business impact, plus all contributing and excluded score IDs."
- **Audit Findings:**
  1. `_build_score()` in `scoring.py`:
     Sonnet added `"source_content_digests": sorted(src_digests)`.
     However, the following explicitly required fields are **still missing** from `score_identity_payload`:
     - `source_record_ids`: `src_ids` is computed on line 432, but never placed in `score_identity_payload`.
     - `mapping IDs` / endpoint context: `original_endpoint_asset_id`, `endpoint_role`, `projection_granularity`.
     - `component_score_ids`, `component_score_views`, `component_view_fallbacks`.
  2. `aggregation.py`:
     Sonnet did not touch `aggregation.py` at all:
     - `AssetRiskSummary` identity (`asum_payload`) omits `asset_content_digest`, `policy_digest`, `as_of`, and `source_content_digests`.
     - `AssessmentRiskSummary` identity (`summary_identity_payload`) omits `source_content_digests`.
  3. Regression Tests:
     All 4 of Sonnet's identity regression tests (`test_CB01`–`test_CB04`) crashed:
     - `test_CB01`: `TypeError: Finding.__init__() got an unexpected keyword argument 'record_id'` (M8 Finding takes `finding_id`, not `record_id`).
     - `test_CB02`, `test_CB03`, `test_CB04`: `TypeError: M13BaseTestCase.make_finding() missing 1 required positional argument: 'evidence_id'`.
- **Verdict:** **INCOMPLETE — REQUIRES CORRECTION**.

---

## 4. Inspection of New Regression Tests

In `tests/test_m13_risk_scoring.py`, Sonnet appended class `CorrectionRegressionTests(M13BaseTestCase)` containing 18 methods.

### Detailed Test Execution Status

| Test Name | Claimed Purpose | Execution Result | Cause of Error |
|---|---|---|---|
| `test_CF01_string_true_rejected_as_completion_proof` | Rejection of `"true"` | **PASSED** | — |
| `test_CF02_string_false_rejected_as_completion_proof` | Rejection of `"false"` | **PASSED** | — |
| `test_CF03_integer_one_rejected_as_completion_proof` | Rejection of `1` | **PASSED** | — |
| `test_CF04_integer_zero_rejected_as_completion_proof` | Rejection of `0` | **PASSED** | — |
| `test_CF05_none_rejected_as_completion_proof` | Rejection of `None` | **PASSED** | — |
| `test_CF06_nonempty_dict_rejected_as_completion_proof` | Rejection of `{...}` | **PASSED** | — |
| `test_CF07_coverage_evaluation_dataclass_rejects_nonbool` | Dataclass validation | **PASSED** | — |
| `test_CF08_bool_true_accepted_as_completion_proof` | Acceptance of `True` | **PASSED** | — |
| `test_CF09_bool_false_accepted_as_completion_proof` | Acceptance of `False` | **PASSED** | — |
| `test_CD01_valid_verified_plus_invalid_unverified_no_potential_unverified` | Defect D scenario | **ERROR** | `make_finding()` called without required `evidence_id` argument |
| `test_CD02_valid_verified_plus_incomplete_no_potential_unverified` | Defect D scenario | **ERROR** | `make_finding()` called without required `evidence_id` argument |
| `test_CD03_valid_unverified_route_alone_emits_potential_unverified` | Defect D control | **ERROR** | `make_finding()` called without required `evidence_id` argument |
| `test_CE01_rejected_finding_invalid_support_quarantined_from_transition` | Defect E quarantine | **ERROR** | `GraphProjection.__init__()` called with invalid kwargs (`assessment_id`) |
| `test_CE02_non_rejected_finding_invalid_support_still_contaminates` | Defect E control | **ERROR** | `GraphProjection.__init__()` called with invalid kwargs (`assessment_id`) |
| `test_CB01_finding_mutation_changes_score_id` | Defect B finding hash | **ERROR** | `Finding.__init__()` called with invalid kwarg `'record_id'` |
| `test_CB02_asset_mutation_changes_score_id` | Defect B asset hash | **ERROR** | `make_finding()` called without required `evidence_id` argument |
| `test_CB03_policy_mutation_changes_score_id` | Defect B policy hash | **ERROR** | `make_finding()` called without required `evidence_id` argument |
| `test_CB04_identical_inputs_produce_identical_score_id` | Defect B determinism | **ERROR** | `make_finding()` called without required `evidence_id` argument |

**Safety Check on Existing Tests:**
- No existing tests were deleted, weakened, or skipped.
- All 1,193 pre-existing tests (including the 68 baseline M13 tests) continue to pass.

---

## 5. Actual Test Execution Results

Command executed:
`$env:PYTHONPATH="src"; python -m unittest discover -s tests -v`

- **Process Exit Code:** `1`
- **Total Discovered & Executed:** `1211`
- **Passed:** `1202`
- **Failures:** `0`
- **Errors:** `9`
- **Skipped:** `0`

Static analysis & compilation:
- `python -m compileall -q main.py src tests`: Exit code `0` (clean).
- `git diff --check`: Exit code `0` (clean, no whitespace/conflict artifacts).

---

## 6. Audit of Remaining Unresolved Issues

Beyond Sonnet's partial work, an audit of the approved specification identified the following architectural and implementation gaps:

### 1. Exposure Resolution Contract (§4.1.0) — Major Gap
`_resolve_exposure()` in `scoring.py` is currently a naive stub:
- **No service attribution:** It accepts only `asset_id` and does not take service/host projection context. It cannot match `port_state` against `Service.protocol` and `Service.port_number`, nor match `service_endpoint` against `service_name` and `port`.
- **No two-service independence:** Two services on the same host cannot be resolved independently.
- **No freshness rule precedence:** Freshness windows and hierarchical rule precedence (`<type>:<source>` > `<type>` > `*:<source>` > `*`) are completely unimplemented.
- **No conflict policy handling:** Does not evaluate `policy.conflict_policy` (`fail_closed`, `freshest_unique`, `precedence_unique`).

### 2. Deep Immutability of `RiskScoringPolicy` (§5.1)
- If a caller passes mutable Python dictionaries for `severity_mapping`, `criticality_mapping`, `exposure_rules`, `risk_bands`, or `freshness_windows`, `RiskScoringPolicy.__post_init__` does not convert them to `FrozenDict`.
- Verified in Python: `p.severity_mapping['critical'] = 999.0` successfully mutates the frozen dataclass attribute!

### 3. Serialization Round-Trip of `MISSING` Sentinel (§6.1, §6.3)
- `canonical.py` serializes `MISSING` as `{"$missing": True}`.
- `serialization.py`'s `_decode()` has no handler for `"$missing"`, returning a raw dictionary `{"$missing": True}` instead of the `MISSING` sentinel.

### 4. Overly Broad Resolver Exception Handling (§2.3.4)
- `resolver.resolve_subject_context()` wraps `resolve_original_asset_to_projected_node()` in bare `try...except Exception: pass`.
- This silences real structural projection errors (such as `CrossAssessmentMappingError` or `InconsistentEndpointMappingError`), allowing callers to inadvertently fall through to unprojected assets.

### 5. Transition Rejected Finding Lifecycle (§3.7)
- As proven in Section 3, `score_transition()` must be corrected so that:
  - If all linked findings are rejected, the transition emits a `REJECTED` diagnostic, not `POTENTIAL_UNVERIFIED`.
  - If a transition has valid verified findings alongside a rejected finding, the rejected finding is quarantined to `rejected_support_record_ids` and does not block the verified finding from emitting `ACCEPTED`.

---

## 7. Recommended Next Implementation Order

To safely complete M13, implementation should proceed in the following sequenced stages:

1. **Phase 1 — Fix the 9 Broken Regression Tests in `test_m13_risk_scoring.py`:**
   - Correct `make_finding()` calls to supply valid `evidence_id`.
   - Correct `Finding` construction in `test_CB01` to use valid M8 fields (`finding_id` instead of `record_id`).
   - Replace direct `GraphProjection()` instantiation in `test_CE01`/`test_CE02` with `MockProj` matching the established pattern in `TransitionScoringTests`.
   - Restore the test suite to a 100% passing baseline (1,211/1,211).

2. **Phase 2 — Complete Correction C (Transition Rejected Finding Lifecycle):**
   - In `score_transition()`, properly evaluate linked findings:
     * If linked findings exist and *all* are `REJECTED`, emit `RiskView.REJECTED` diagnostic.
     * Filter out rejected findings from positive calculation while preserving them in `rejected_support_record_ids`.
     * Allow non-rejected verified findings to support `RiskView.ACCEPTED`.

3. **Phase 3 — Complete Correction D (Identity Derivation):**
   - In `scoring.py` `_build_score()`, add missing fields: `source_record_ids`, endpoint mapping metadata (`original_endpoint_asset_id`, `endpoint_role`, `projection_granularity`), and component score/view mappings.
   - In `aggregation.py`, add `source_content_digests`, `policy_digest`, and `as_of` to `asum_payload` and `summary_identity_payload`.

4. **Phase 4 — Fix Model Immutability & Serialization Compatibility:**
   - In `models.py`, ensure `RiskScoringPolicy.__post_init__` normalizes all dict inputs to `FrozenDict`.
   - In `serialization.py`, add `"$missing"` handling to `_decode()` so `MISSING` round-trips cleanly.

5. **Phase 5 — Implement Full Exposure Resolution Contract (§4.1.0):**
   - Implement service-specific observation matching against `Service.protocol` and `Service.port_number`.
   - Implement freshness evaluation using `collected_at` and policy precedence.
   - Implement conflict policy evaluation (`fail_closed`, `freshest_unique`, `precedence_unique`).
   - Add unit tests for two services on the same host and conflicting observation states.

6. **Phase 6 — Harden Resolver Exceptions (§2.3.4):**
   - Narrow exception handling in `resolver.py` to catch only expected lookup misses (`MissingProjectedGraphNodeError`, `MissingResolvedAssetError`), allowing `CrossAssessmentMappingError` to propagate fail-closed.

---

## Final Milestone Verdict

```text
SONNET CHANGES PARTIALLY APPROVED — CORRECTIONS REQUIRED
```

**Reasoning:**\
Sonnet correctly addressed the core boolean validation in `coverage.py` and the finding route-isolation condition in `scoring.py`. However, the rejected-finding transition lifecycle logic is flawed (illegally emitting positive risk for rejected findings), the score identity derivation remains incomplete across both `scoring.py` and `aggregation.py`, and 9 of the 18 newly added regression tests fail to execute due to helper argument mismatches and broken mock fixtures, leaving the repository in a failing test state (exit code `1`). Corrections must be applied before progressing to the remaining M13 requirements.
