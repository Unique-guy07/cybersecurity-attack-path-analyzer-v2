# M13 Path-View Specification Revision

**Status:** Approved normative specification (Revision 7).
**Baseline:** Approved `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` (Revision 7; Revision 6 is preserved as the historical baseline).
**Scope:** Path scoring (`score_attack_path()`) and downstream contracts only. This document does not modify M8–M12 contracts or implement M14.

## 1. Executive summary and baseline verification (Phase 1)

This revision reconciles the approved M13 Architecture and Implementation Plan
(Revision 6) with the actual M13 implementation in
`src/attack_path_analyzer/risk_scoring/scoring.py`,
`src/attack_path_analyzer/risk_scoring/models.py`,
`src/attack_path_analyzer/risk_scoring/aggregation.py`,
`src/attack_path_analyzer/risk_scoring/canonical.py`,
`src/attack_path_analyzer/attack_transitions/models.py`, and
`tests/test_m13_risk_scoring.py`.

### Verified existing behaviour vs. plan baseline

1. **`path_verified=False` barrier:** `TraceableAttackPath.__post_init__()`
   strictly requires `path_verified is False`. `score_attack_path()` always
   sets `accepted_eligible=False` and `accepted_ineligibility_reason=
   "path_verified_false"`. Verified by
   `test_N10_all_verified_hops_with_path_verified_false_never_accepted` and
   `test_P14_path_component_view_composition_and_fallback_rules`.
2. **Actual `score_transition()` view emissions:** `score_transition()` only
   ever emits:
   - `RiskView.REJECTED` (when `transition.verification_status == REJECTED` or
     all linked findings are `REJECTED`),
   - `RiskView.POTENTIAL_INCOMPLETE` (when `has_invalid_support`,
     `EVALUATION_INCOMPLETE`, or `NOT_EVALUATED`),
   - `RiskView.ACCEPTED` (when `CONDITIONS_SATISFIED` and verified route),
   - `RiskView.POTENTIAL_UNVERIFIED` (when `CONDITIONS_SATISFIED` and
     unverified route), and
   - `RiskView.BLOCKED` (when `CONDITIONS_NOT_SATISFIED`).
   `score_transition()` **never** emits `RiskView.SCENARIO` (even for
   `EvidenceType.MODELED`), **never** emits `RiskView.STRUCTURAL` (it emits
   `POTENTIAL_INCOMPLETE` for `NOT_EVALUATED`), and **never** emits
   `RiskView.POTENTIAL_INCOMPLETE` for `CONDITIONS_SATISFIED` transitions
   (even when `exposure` is `UNKNOWN` or `BOUNDED`).
3. **Actual `score_attack_path()` behaviour:** Currently selects a single
   `requested_view` from `path.verification_status == REJECTED` -> `REJECTED`,
   `path.is_hypothetical` -> `SCENARIO`, `path.is_structural_only` ->
   `STRUCTURAL`, else `POTENTIAL_UNVERIFIED`. It never selects `BLOCKED` or
   `POTENTIAL_INCOMPLETE`, always passes `VerificationStatus.UNVERIFIED` to
   `_build_score()`, and demands `requested_view` on **every** hop—failing on
   mixed-state paths, multi-hop `REJECTED` paths with non-rejected hops,
   `SCENARIO` paths, and `STRUCTURAL` paths when fed real `score_transition()`
   outputs.
4. **Actual `_build_score()` and `models.py` enums:** `RiskScoreStatus.INELIGIBLE`
   (`"ineligible"`) and `RiskBand.INELIGIBLE` (`"ineligible"`) already exist in
   `models.py` and are accepted by `RiskScore.__post_init__()`. However,
   `_build_score()` currently sets `numeric_result_kind="ineligible"` for
   `RiskView.REJECTED` while setting `technical_score_status=INCOMPLETE` and
   `technical_risk_band=UNAVAILABLE` when `dimensions=()` (and still computes
   bounds if `dimensions` are passed).
5. **Actual provenance and hashing (`_build_score()`, `canonical.py`):**
   `score_attack_path()` passes `source_records=list(components) + [path]`.
   `source_content_digest(path)` recursively serializes `TraceableAttackPath`,
   including `PathHop.alternative_transitions`, so mutating an alternative
   changes `source_content_digest(path)` and `score_id`. However, `_build_score()`
   does **not** currently extract individual alternative transition IDs into
   `source_record_ids` or `rejected_route_ids`—only the enclosing `path`
   digest is stored in `source_content_digests`.

### Resolved Review Findings

These are **proposed revised rules** (distinct from existing behaviour above):

1. **Non-circular dimension eligibility:** Classify the primary lifecycle view
   from representative transition states alone (`verification_status`,
   `evidence_type`, `evaluation_status`) before inspecting `RiskDimension` or
   `transition_scores`. Resolve component scores for that primary view. For
   `POTENTIAL_UNVERIFIED`, inspect the four required dimensions on the resolved
   component scores to set `technical_score_status` (`COMPLETE`, `BOUNDED`, or
   `INCOMPLETE`) and `uncertainty_flags` without re-selecting views.
2. **Component-view mismatch resolution (Approach B recommended):** Do not
   extend `score_transition()` to fabricate cross-view scores (e.g., `BLOCKED`
   on satisfied hops) and do not silently substitute one view's score for
   another. Where exact per-hop components exist for the primary view (all
   hops `CONDITIONS_SATISFIED` -> `POTENTIAL_UNVERIFIED`; all hops
   `CONDITIONS_NOT_SATISFIED` -> `BLOCKED`; all hops incomplete-evaluation ->
   `POTENTIAL_INCOMPLETE`), require exact components for every hop and run
   numerical aggregation. Where `score_transition()` does not emit the path's
   dominant diagnostic view for every hop (`STRUCTURAL`, `SCENARIO`, mixed-state
   `BLOCKED`, mixed-state `POTENTIAL_INCOMPLETE`, and `REJECTED`), require
   exact components for the hops carrying the dominant state (where applicable)
   and emit a **diagnostic-only** path `RiskScore` with no numeric bounds.
3. **Potential-view coexistence:** Emit `POTENTIAL_UNVERIFIED` only (not both
   `POTENTIAL_UNVERIFIED` and `POTENTIAL_INCOMPLETE`) when all representatives
   are `CONDITIONS_SATISFIED` and dimensions are incomplete, because
   `score_transition()` does not emit `POTENTIAL_INCOMPLETE` for satisfied
   transitions and duplicating the same dimensions under two views provides no
   distinct, defensible information.
4. **Rejected path status and risk-band handling:** Emit a diagnostic-only
   `REJECTED` path `RiskScore` with `score_view=REJECTED`,
   `verification_status=REJECTED`, `accepted_eligible=False`,
   `numeric_result_kind="ineligible"`, `technical_score_min=None`,
   `technical_score_max=None`, `business_score_min=None`,
   `business_score_max=None`, `technical_score_status=INELIGIBLE`, and
   `technical_risk_band=INELIGIBLE`. Require exact `REJECTED` component scores
   only for representatives whose `verification_status == REJECTED`.
5. **Secondary diagnostics & provenance/identity:** Preserve secondary hop
   states via deterministic `path_state:<transition_id>:<eval>:<ver>:<ev_type>`
   tags in `uncertainty_flags` and `explanation`. Separate numerical inputs,
   identity-relevant provenance (including `TraceableAttackPath` canonical
   digest with nested alternatives), and diagnostic-only provenance; explicitly
   record rejected alternative IDs in `rejected_route_ids` (proposed) while
   noting existing code only stores the enclosing path digest.

---

## 2. Final applicability matrix (10-case coverage)

Primary lifecycle precedence (highest to lowest, mutually exclusive):

`REJECTED` > `SCENARIO` > `BLOCKED` > `STRUCTURAL` > `POTENTIAL_INCOMPLETE` > `POTENTIAL_UNVERIFIED`

(`ACCEPTED` is never emitted for current M12 paths where `path_verified=False`.)

| # | Representative hop states | Path view emitted | Exact component views actually available from `score_transition()` | Every hop requires exact path-view component? | Numerical aggregation allowed? | Diagnostic-only? | Missing component handling |
|---:|---|---|---|---|---|---|---|
| 1 | All `NOT_EVALUATED` (none rejected/modeled) | `STRUCTURAL` | `POTENTIAL_INCOMPLETE` on each hop (`STRUCTURAL` not emitted) | No (do not substitute `POTENTIAL_INCOMPLETE`) | No | Yes | Expected absence of `STRUCTURAL`; if `POTENTIAL_INCOMPLETE` or `STRUCTURAL` has invalid support, fail closed. |
| 2 | Modeled (`>=1 MODELED`, none rejected) + all `CONDITIONS_SATISFIED` | `SCENARIO` | `ACCEPTED` / `POTENTIAL_UNVERIFIED` (`SCENARIO` not emitted; even if supplied, never numerically aggregated) | No (always diagnostic-only) | No | Yes | Expected absence of `SCENARIO` from `score_transition()`; invalid support or mismatched component metadata fails closed. |
| 3 | Modeled (`>=1 MODELED`, none rejected) + blocked or incomplete | `SCENARIO` | `BLOCKED` / `POTENTIAL_INCOMPLETE` / `POTENTIAL_UNVERIFIED` (`SCENARIO` not emitted) | No (do not substitute non-scenario scores) | No | Yes | Expected absence of `SCENARIO`; retain blocked/incomplete secondary tags. |
| 4 | All `CONDITIONS_NOT_SATISFIED` (none rejected/modeled) | `BLOCKED` | Exact `BLOCKED` on every hop | Yes (`BLOCKED` per hop) | Yes (`0.0..0.0`, `COMPLETE`) | No (numeric `0.0` diagnostic) | Missing `BLOCKED` component or invalid support raises `MissingPathComponentViewError`. |
| 5 | Mixed `CONDITIONS_NOT_SATISFIED` + `CONDITIONS_SATISFIED` (none rejected/modeled) | `BLOCKED` | `BLOCKED` on blocked hop(s); `ACCEPTED`/`POTENTIAL_UNVERIFIED` on satisfied hop(s) | Blocked hop(s) only | No (do not substitute satisfied hop scores) | Yes | Missing `BLOCKED` on a blocked hop raises `MissingPathComponentViewError`; absence on satisfied hops is expected. |
| 6 | Mixed `CONDITIONS_NOT_SATISFIED` + `EVALUATION_INCOMPLETE`/`NOT_EVALUATED` (none rejected/modeled) | `BLOCKED` | `BLOCKED` on blocked hop(s); `POTENTIAL_INCOMPLETE` on incomplete hop(s) | Blocked hop(s) only | No (do not substitute incomplete hop scores) | Yes | Missing `BLOCKED` on a blocked hop raises `MissingPathComponentViewError`; absence on incomplete hops is expected. |
| 7 | All `EVALUATION_INCOMPLETE` (or mixed `EVALUATION_INCOMPLETE` + `NOT_EVALUATED`; none rejected/modeled/blocked) | `POTENTIAL_INCOMPLETE` | Exact `POTENTIAL_INCOMPLETE` on every hop | Yes (`POTENTIAL_INCOMPLETE` per hop) | Yes (bounded/incomplete interval) | No | Missing `POTENTIAL_INCOMPLETE` or invalid support raises `MissingPathComponentViewError`. |
| 8 | Mixed `CONDITIONS_SATISFIED` + `EVALUATION_INCOMPLETE`/`NOT_EVALUATED` (none rejected/modeled/blocked) | `POTENTIAL_INCOMPLETE` | `ACCEPTED`/`POTENTIAL_UNVERIFIED` on satisfied hop(s); `POTENTIAL_INCOMPLETE` on incomplete hop(s) | Incomplete/not-evaluated hop(s) only | No (do not substitute satisfied hop scores) | Yes | Missing `POTENTIAL_INCOMPLETE` on an incomplete hop raises `MissingPathComponentViewError`; absence on satisfied hops is expected. |
| 9 | Rejected (`>=1` rep `verification_status=REJECTED`) + non-rejected reps | `REJECTED` | `REJECTED` on rejected hop(s); non-rejected views on other hop(s) | Rejected hop(s) only | No | Yes | Missing `REJECTED` on a rejected hop or invalid support raises `MissingPathComponentViewError`; absence on non-rejected hops is expected. |
| 10 | All `CONDITIONS_SATISFIED` (none rejected/modeled) with incomplete/bounded dimensions | `POTENTIAL_UNVERIFIED` only | Exact `POTENTIAL_UNVERIFIED` (or verified `ACCEPTED` fallback) on every hop | Yes (`POTENTIAL_UNVERIFIED` or permitted `ACCEPTED` fallback) | Yes (`None..None` `INCOMPLETE` or `[low, high]` `BOUNDED`) | No | Missing `POTENTIAL_UNVERIFIED` (with no permitted fallback) or invalid support raises `MissingPathComponentViewError`. |

`RiskScore.contribution_views` for every emitted record is `(score_view,)`.
Deterministic ordering follows `VIEW_ORDER`: `ACCEPTED`, `POTENTIAL_UNVERIFIED`,
`POTENTIAL_INCOMPLETE`, `STRUCTURAL`, `BLOCKED`, `SCENARIO`, `REJECTED`.

---

## 3. Exact component-resolution rules & design decision (A vs. B)

### Design decision: Approach A vs. Approach B

- **Approach A (Extend `score_transition()` to emit cross-view component scores):**
  Rejected. Extending `score_transition()` to emit `BLOCKED` for a
  `CONDITIONS_SATISFIED` transition, `SCENARIO` for an `OBSERVED` transition,
  or `POTENTIAL_INCOMPLETE` for a `CONDITIONS_SATISFIED` transition would
  fabricate transition-level classifications that contradict the transition's
  own evaluation and evidence state.
- **Approach B (Recommended — Diagnostic-only path records when exact per-hop component views do not exist):**
  Keep `score_transition()`'s existing lifecycle contracts unchanged. Never
  fabricate component scores and never silently substitute `ACCEPTED`,
  `POTENTIAL_UNVERIFIED`, `BLOCKED`, `STRUCTURAL`, `SCENARIO`, or
  `POTENTIAL_INCOMPLETE` scores for one another.
  - Use **numerical path aggregation** when every hop naturally produces the
    requested view (`POTENTIAL_UNVERIFIED` with `ACCEPTED` fallback for Case 10;
    all-blocked `BLOCKED` for Case 4; all-incomplete `POTENTIAL_INCOMPLETE` for
    Case 7).
  - Emit a **diagnostic-only path record** when the path's dominant view is
    inherently diagnostic or mixed-state (`STRUCTURAL` Case 1, `SCENARIO` Cases
    2–3, mixed `BLOCKED` Cases 5–6, mixed `POTENTIAL_INCOMPLETE` Case 8, and
    `REJECTED` Case 9).

### Non-circular processing sequence

1. **Validate & index:** Validate `path` and `projection` (same
   `assessment_id`). Validate every score in `transition_scores` (both
   `Mapping` and `Iterable` inputs): verify `subject_type == "transition"`,
   `assessment_id == path.assessment_id`, `endpoint_role == "target"`,
   compatible `projection_granularity` (when non-`None`), and—for `Mapping`
   inputs—exact equality between the 3-tuple key `(transition_id,
   context_asset_id, score_view)` and the score's own `subject_id`,
   `context_asset_id`, and `score_view.value`. Duplicate keys raise
   `DuplicateIdError`; mismatched metadata or conflicts raise
   `CrossAssessmentScoreError` or `InconsistentEndpointMappingError`. Empty
   `score_map` raises `MissingPathComponentViewError`.
2. **Primary view selection:** Inspect `PathHop.representative_transition`
   states (`verification_status`, `evidence_type`, `evaluation_status`) using
   the §2 precedence table—without inspecting `RiskDimension` or
   `transition_scores` availability.
3. **Component resolution:**
   - **Numeric all-hop views (`POTENTIAL_UNVERIFIED`, all-blocked `BLOCKED`,
     all-incomplete `POTENTIAL_INCOMPLETE`):** Resolve `(rep_id,
     resolved_target_id, view)` for every hop. Only `POTENTIAL_UNVERIFIED`
     permits fallback to `(rep_id, resolved_target_id, "accepted")`, and only
     when `verification_status == VERIFIED`, no rejected/invalid support, and
     non-scenario. Missing component or `invalid_support_record_ids` fails
     closed with `MissingPathComponentViewError`.
   - **Mixed/diagnostic views (`STRUCTURAL`, `SCENARIO`, mixed `BLOCKED`,
     mixed `POTENTIAL_INCOMPLETE`, `REJECTED`):** Resolve exact components
     for the hops whose state matches the dominant view (where `score_transition()`
     emits that view: `REJECTED` hops for `REJECTED`, `CONDITIONS_NOT_SATISFIED`
     hops for mixed `BLOCKED`, incomplete/not-evaluated hops for mixed
     `POTENTIAL_INCOMPLETE`). Fail closed on missing required dominant-hop
     component or any `invalid_support_record_ids` on any hop's component.
4. **Dimension completeness check (`POTENTIAL_UNVERIFIED` only):** Inspect the
   four required dimensions (`severity`, `criticality`, `exposure`,
   `feasibility`) on the resolved `POTENTIAL_UNVERIFIED` components. All four
   must be present on every hop with finite non-`None` bounds and
   `RiskDimensionStatus.COMPLETE` for `technical_score_status=COMPLETE`. Any
   `None` bound or absent dimension yields `technical_score_status=INCOMPLETE`
   (`t_min=None, t_max=None`); finite `BOUNDED` dimensions yield
   `technical_score_status=BOUNDED`. Never emit a second `POTENTIAL_INCOMPLETE`
   record for an all-satisfied path.

---

## 4. Numeric versus diagnostic-only rules

### Numeric path records (Cases 4, 7, 10)

- Preserve existing M13 bottleneck math:
  `S_path = min_i(S_i)`, `A_path = min_i(A_i)`, `E_path = min_i(E_i)`,
  `F_path = min_i(F_i)`, `L = 1 / (1 + lambda * (hop_count - 1))`,
  `T_path = outward_round(100 * S * A * E * F * L)`, and path-scoped
  `BusinessImpactInput` `B_path = outward_round(T_path * I)`.
- **Potential-view coexistence numerical example & trade-off (Case 10):**
  For a 2-hop satisfied path (`lambda=0.10`, `L=1/1.1`, `I=0.50`) where H1 has
  `(S=0.8, A=0.8, E=0.5, F=0.8)` (`25.60`) and H2 has `(S=UNKNOWN None..None,
  A=0.7, E=0.9, F=0.6)` (`None..None`):
  - Under actual `score_transition()` contracts, H2 emits only
    `POTENTIAL_UNVERIFIED` (`S=UNKNOWN`), so the path `POTENTIAL_UNVERIFIED`
    record has `t_min=None, t_max=None` (`INCOMPLETE`), `b_min=None, b_max=None`
    (`UNAVAILABLE`), is placed in `potential_unverified_maxima.excluded_score_ids`,
    and is skipped by `prioritize_risks()`.
  - Emitting a second `POTENTIAL_INCOMPLETE` record with the same dimensions
    would duplicate `None..None`. Only if `score_transition()` were separately
    extended to emit bounded `POTENTIAL_INCOMPLETE` (e.g., `S=0.4..0.6 BOUNDED`
    on H2) would `POTENTIAL_INCOMPLETE` yield a distinct interval (`[7.63, 11.46]`
    technical, `[3.81, 5.73]` business).
  - **Trade-off:** Single-view `POTENTIAL_UNVERIFIED` avoids fabricating
    component scores and prevents cross-view double-counting in M14, at the cost
    that satisfied paths with missing observations sit in
    `potential_unverified_maxima.excluded_score_ids` rather than
    `potential_incomplete_maxima`.

### Diagnostic-only path records (Cases 1, 2, 3, 5, 6, 8, 9)

For any diagnostic-only path record:
- **Numeric bounds & statuses:**
  - `technical_score_min = None`, `technical_score_max = None`
  - `business_score_min = None`, `business_score_max = None`
  - `business_score_status = RiskScoreStatus.UNAVAILABLE`
  - `business_risk_band = RiskBand.UNAVAILABLE`
  - For `REJECTED` (Case 9): `technical_score_status = RiskScoreStatus.INELIGIBLE`,
    `technical_risk_band = RiskBand.INELIGIBLE`, `numeric_result_kind = "ineligible"`.
  - For non-rejected diagnostic-only views (`STRUCTURAL`, `SCENARIO`, mixed
    `BLOCKED`, mixed `POTENTIAL_INCOMPLETE`): `technical_score_status =
    RiskScoreStatus.UNAVAILABLE`, `technical_risk_band = RiskBand.UNAVAILABLE`,
    `numeric_result_kind = "unavailable"`.
- **Component & route retention:**
  - `route_transition_ids` retains **all** representative transition IDs.
  - `component_score_ids` and `component_score_views` retain only the exact
    dominant-view component scores actually resolved (may be empty `()` for
    `STRUCTURAL` and `SCENARIO` when `score_transition()` emits no matching
    component view).
  - Secondary hop states are preserved in `uncertainty_flags` as sorted
    `path_state:<transition_id>:<evaluation_status>:<verification_status>:<evidence_type>`
    tags and in `explanation`.
- **Positive-risk & downstream handling:**
  - `accepted_eligible = False` (`accepted_ineligibility_reason = "path_verified_false"`).
  - Never contributes to `accepted_maxima`, `potential_unverified_maxima`, or
    `risk_presence` (`"none"` unless other positive scores exist).
  - Placed in `diagnostic_score_ids` (or `excluded_score_ids` for `SCENARIO`)
    by `_compute_maxima_for_bucket()`, and skipped by `prioritize_risks()`
    because bounds are `None`.

---

## 5. Rejected-path status handling (Phase 3)

Verified against `models.py` (`RiskScoreStatus.INELIGIBLE = "ineligible"`,
`RiskBand.INELIGIBLE = "ineligible"`, `RiskView.REJECTED = "rejected"`,
`VerificationStatus.REJECTED = "rejected"`):

- **Exact output contract for `REJECTED` path (Case 9):**
  - `score_view = RiskView.REJECTED`
  - `contribution_views = (RiskView.REJECTED,)`
  - `verification_status = VerificationStatus.REJECTED`
  - `accepted_eligible = False`
  - `accepted_ineligibility_reason = "path_verified_false"`
  - `numeric_result_kind = "ineligible"`
  - `technical_score_min = None`, `technical_score_max = None`
  - `business_score_min = None`, `business_score_max = None`
  - `technical_score_status = RiskScoreStatus.INELIGIBLE` *(requires updating
    `_build_score()`, which currently sets `INCOMPLETE` when `dimensions=()`)*
  - `technical_risk_band = RiskBand.INELIGIBLE` *(requires updating
    `_build_score()`, which currently sets `UNAVAILABLE` when bounds are `None`)*
  - `business_score_status = RiskScoreStatus.UNAVAILABLE`,
    `business_risk_band = RiskBand.UNAVAILABLE`
- **Component resolution:** Require exact `REJECTED` component scores **only**
  for representatives with `verification_status == VerificationStatus.REJECTED`.
  Never fabricate `REJECTED` components for non-rejected representatives.

---

## 6. Provenance and score identity rules (Phase 4)

1. **Numerical calculation inputs:** Only `PathHop.representative_transition`s,
   their resolved component `RiskScore`s (when numeric aggregation applies),
   `policy` (`path_length_penalty_lambda`, mappings, bands), path-scoped
   `BusinessImpactInput`, and `length_penalty`. Alternatives **never** enter
   numerical calculations or view classification.
2. **Identity-relevant provenance (hashed into `score_id`):**
   - `calculation_version`, `policy_digest`, `as_of`, `score_view`,
     `verification_status`, `confidence`, `accepted_eligible`,
     `accepted_ineligibility_reason`, `path_level_eligibility_reason`,
     `length_penalty`, `dimensions`, `impact_digest`.
   - `route_transition_ids` (all representative transition IDs, sorted).
   - `component_score_ids`, `component_score_views`, `component_view_fallbacks`
     (only the component scores actually resolved for this path view).
   - `source_content_digests` including `source_content_digest(path)`. Because
     `canonical_value(path)` recursively serializes `TraceableAttackPath.hops`
     including `PathHop.alternative_transitions`, **mutating an alternative
     transition changes `source_content_digest(path)` and `score_id`**, while
     leaving numerical bounds and `score_view` unchanged.
3. **Diagnostic-only provenance:**
   - Per-hop `path_state:...` tags in `uncertainty_flags` and `explanation`
     (preserved for mixed-state diagnostics without altering view precedence).
   - **Existing vs. proposed alternative IDs:** In the existing implementation,
     `_build_score()` stores `source_content_digest(path)` in
     `source_content_digests`, and does **not** extract individual alternative
     transition IDs into `source_record_ids` or `rejected_route_ids`. As a
     proposed enhancement, `score_attack_path()` should also record all
     representative transition IDs in `source_record_ids` and any rejected
     alternative transition IDs in `rejected_route_ids` (so rejected
     alternatives are explicitly inspectable without parsing `path`).

---

## 7. Downstream compatibility (Phase 5)

| Surface | Required behaviour |
|---|---|
| `build_assessment_risk_summary()` | Indexes paths by `(path_id, score_view)`. Rejects duplicate `(path_id, score_view)` pairs. Accepts diagnostic-only path records (`None..None` bounds) without error. |
| Per-view maxima (`ScoredMaxSummary`) | `ACCEPTED` remains empty for M12 paths. Numeric `POTENTIAL_UNVERIFIED` populates `potential_unverified_maxima`; `None..None` `POTENTIAL_UNVERIFIED` and `SCENARIO` go to `excluded_score_ids`; `REJECTED` and `None..None` `POTENTIAL_INCOMPLETE` / `BLOCKED` / `STRUCTURAL` go to `diagnostic_score_ids`. |
| `prioritize_risks()` | Filters by `score_view` and `contribution_views == (view,)`. Skips any record where `min` or `max` is `None` (so diagnostic-only records are never ranked as numeric risk). |
| Positive-risk presence | Only `ACCEPTED` (future) and bounded/complete `POTENTIAL_UNVERIFIED` can establish positive-risk presence. `POTENTIAL_INCOMPLETE`, `BLOCKED`, `STRUCTURAL`, `SCENARIO`, and `REJECTED` never leak into positive risk. |
| Serialization | Generic `RiskScore` serialization round-trips `INELIGIBLE` status/band, `None` bounds, `uncertainty_flags`, `rejected_route_ids`, and `component_view_fallbacks` unchanged. |
| M14 integration | Group all records by `(assessment_id, path_id)`. One logical path must never be counted as multiple independent attacks even if it has multiple diagnostic/view records. |

---

## 8. Complete regression-test matrix (Phase 6)

**Revision 7 Implementation & Execution Status:**
- **Approved Revision 7 test requirements:** Defined by the 15 contract rows in the matrix below plus component-index, `subject_type`, mapping-key, and metadata-validation coverage.
- **Tests actually implemented and executed:** `20` Revision 7 path tests in `PathViewRevision7Tests` (`tests/test_m13_risk_scoring.py`), covering all 10 representative-state cases, preflight/missing-score, invalid support, empty/duplicate/conflicting indexes, exact `SCENARIO` diagnostic-only enforcement, `Mapping`/`Iterable` metadata validation (`assessment_id`, `subject_type`, `subject_id`, `context_asset_id`, `endpoint_role`, `projection_granularity`, `score_view`, malformed/mismatched `Mapping` keys), rejected-alternative identity, and downstream isolation.
- **Current verified counts:** `108` M13 tests (`20` Revision 7 path tests) and `1,233` full-project tests (`0` failures, `0` errors, `0` skipped). Planned matrix rows remain the normative test contract; completed coverage is provided by `PathViewRevision7Tests` and the existing M13 suite.

| Case / Contract | Proposed test name | Assertions required |
|---|---|---|
| Case 1: All `NOT_EVALUATED` | `test_path_all_not_evaluated_emits_diagnostic_structural` | Single `STRUCTURAL` record, `None..None`, `UNAVAILABLE`, `path.verification_status`, all rep IDs in `route_transition_ids`, no `POTENTIAL_INCOMPLETE` substitution. |
| Case 2: Modeled + satisfied | `test_path_modeled_satisfied_emits_diagnostic_scenario` | Single `SCENARIO` record, `None..None`, `UNAVAILABLE`, `UNVERIFIED`, no `POTENTIAL_UNVERIFIED`/`ACCEPTED` substitution. |
| Case 3: Modeled + blocked/incomplete | `test_path_modeled_mixed_emits_scenario_and_retains_secondary_states` | Single `SCENARIO` record, diagnostic-only, secondary blocked/incomplete `path_state:...` tags in `uncertainty_flags`. |
| Case 4: All `CONDITIONS_NOT_SATISFIED` | `test_path_all_blocked_composes_zero_numeric_blocked` | Single `BLOCKED` record, `0.0..0.0` `COMPLETE`, exact `BLOCKED` component IDs, `path.verification_status`, no positive-risk leakage. |
| Case 5: Blocked + satisfied | `test_path_blocked_and_satisfied_emits_diagnostic_blocked` | Single `BLOCKED` record, diagnostic-only, requires `BLOCKED` only on blocked hop(s), retains satisfied hop `path_state:...` tag. |
| Case 6: Blocked + incomplete | `test_path_blocked_and_incomplete_emits_diagnostic_blocked` | Single `BLOCKED` record, diagnostic-only, requires `BLOCKED` only on blocked hop(s), retains incomplete hop `path_state:...` tag. |
| Case 7: All incomplete evaluation | `test_path_all_incomplete_evaluation_composes_potential_incomplete` | Single `POTENTIAL_INCOMPLETE` record, exact `POTENTIAL_INCOMPLETE` components for all hops, bounded interval, `UNVERIFIED`. |
| Case 8: Satisfied + incomplete evaluation | `test_path_satisfied_and_incomplete_emits_diagnostic_potential_incomplete` | Single `POTENTIAL_INCOMPLETE` record, diagnostic-only, requires `POTENTIAL_INCOMPLETE` only on incomplete hop(s), no `POTENTIAL_UNVERIFIED` substitution. |
| Case 9: Rejected + non-rejected | `test_path_rejected_multihop_diagnostic_ineligible` | Single `REJECTED` record, `verification_status=REJECTED`, `accepted_eligible=False`, `numeric_result_kind="ineligible"`, `None..None`, `technical_score_status=INELIGIBLE`, `technical_risk_band=INELIGIBLE`, only rejected hop `REJECTED` component required. |
| Case 9 (mixed w/ modeled) | `test_path_rejected_and_modeled_precedence_and_diagnostics` | `REJECTED` beats `SCENARIO`; both rejected and modeled `path_state:...` tags retained. |
| Case 10: All satisfied + incomplete dims | `test_path_satisfied_incomplete_dims_single_pu_record` | Single `POTENTIAL_UNVERIFIED` record (no `POTENTIAL_INCOMPLETE`), `None..None` `INCOMPLETE` (or `BOUNDED`), excluded from positive maxima. |
| Non-circular preflight | `test_path_missing_pu_score_raises_before_dimension_check` | Missing PU component raises `MissingPathComponentViewError`; present PU with `UNKNOWN` dim yields `INCOMPLETE`. |
| Invalid support | `test_path_invalid_required_support_fails_closed` | Any required or dominant-hop component with `invalid_support_record_ids` raises `invalid_required_support`. |
| Alternative identity | `test_rejected_alternative_mutation_changes_score_id_only` | Mutating alternative changes `score_id` and `source_content_digests` while keeping view and numeric bounds identical; `rejected_route_ids` records rejected alternative. |
| Downstream & ordering | `test_path_downstream_isolation_ordering_and_no_double_count` | `VIEW_ORDER` sorting, `build_assessment_risk_summary()` bucket isolation, `prioritize_risks()` skips diagnostic-only records, no positive-risk leakage. |

---

## 9. Versioning recommendation

Advance `RiskScoringPolicy.calculation_version` from `m13-v1` to `m13-v2` upon
approval and implementation. Historical serialized `m13-v1` records retain
their original `score_id` and `calculation_version`; new `m13-v2` runs produce
distinct deterministic `score_id`s and `AssessmentRiskSummary.summary_id`s.

---

## 10. Approved Revision 7 decisions

1. **Approve Approach B (diagnostic-only path records for `STRUCTURAL`,
   `SCENARIO`, mixed `BLOCKED`, mixed `POTENTIAL_INCOMPLETE`, and `REJECTED`)**
   rather than extending `score_transition()` to fabricate cross-view
   component scores (Approach A).
2. **Approve single-view `POTENTIAL_UNVERIFIED` for Case 10** (all-satisfied
   paths with incomplete/bounded dimensions), rather than coexisting
   `POTENTIAL_UNVERIFIED` + `POTENTIAL_INCOMPLETE`.
3. **Approve amending Revision 6 §§2.3.6 and 8.3** for per-rejected-hop
   `REJECTED` component resolution and updating `_build_score()` to set
   `technical_score_status=INELIGIBLE` and `technical_risk_band=INELIGIBLE` on
   `RiskView.REJECTED`.
4. **Approve secondary diagnostic encoding** (`path_state:...` tags in
   `uncertainty_flags`, plus explicit `rejected_route_ids` for rejected
   alternatives) without changing `RiskScore` dataclass fields.
5. **Confirm §6.3 content-bound identity** (alternative mutations change
   `score_id` via `source_content_digest(path)`), `m13-v2` versioning, and M14
   single-path grouping.

---

## 11. Final implementation acceptance criteria

Revision 7 implementation must satisfy:
- Every one of Cases 1–10 in §2 produces the exact view, cardinality,
  numeric/diagnostic status, and `verification_status`.
- Current M12 paths (`path_verified=False`) never emit `ACCEPTED` or
  `accepted_eligible=True`.
- `REJECTED` path records emit `technical_score_status=INELIGIBLE`,
  `technical_risk_band=INELIGIBLE`, `numeric_result_kind="ineligible"`, and
  `None..None` bounds without requiring `REJECTED` scores on non-rejected hops.
- No component scores are fabricated or silently substituted across views.
- Missing required components and invalid support fail closed with
  `MissingPathComponentViewError`.
- Secondary hop states and alternative provenance are preserved per §§4 and 6.
- Downstream summary, maxima, prioritization, serialization, and M14 grouping
  prevent positive-risk leakage and cross-view double-counting.
- All §8 regression tests are added and pass alongside the existing suite.
