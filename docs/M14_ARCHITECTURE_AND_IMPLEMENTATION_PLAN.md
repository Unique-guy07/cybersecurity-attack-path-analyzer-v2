# Milestone 14: Defensive Mitigation Simulation, Validation, and Remediation Guidance
## Architectural Analysis, Formal Engineering Specification, and Staged Implementation Plan (Revision 3 — Final Technical Correction)

**Status:** Corrected Architecture & Specification (Pre-Implementation Review)\
**Date:** November 2026\
**Target Repository:** `cybersecurity-attack-path-analyzer-v2`\
**Baseline:** M1–M13 complete and verified (M13 `m13-v2` Revision 7 approved; 1,233 tests recorded in `docs/M13_FINAL_VERIFICATION_REPORT.md`; M13 closed and unchanged)\
**Preceding Milestones:** M1–M7 (Discrete Graph Foundation) $\rightarrow$ M8 (Unified Security Models & Projections) $\rightarrow$ M9 (Network Discovery) $\rightarrow$ M10 (Host Assessment) $\rightarrow$ M11 (Vulnerability Intelligence) $\rightarrow$ M12 (Attack Transition Builder & Path Tracing) $\rightarrow$ M13 (Risk Scoring & Prioritization)\
**Succeeding Milestones:** M15 (Persistence & Backend API) $\rightarrow$ M16 (Frontend Dashboard) $\rightarrow$ M17 (End-to-End Validation)

---

## 1. Executive Summary & Intended M14 Responsibility

Based on `docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md` (§6.2 item 10, §11.2, §12.1), `docs/M12_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` (§1), and `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` (§7, §10), **Milestone 14 (M14)** is the **Defensive Mitigation Simulation, Validation, and Remediation Guidance** layer of the Cybersecurity Attack-Path and Network Weakness Analyzer.

M14 bridges M12 (`AttackTransition`s, `TraceableAttackPath`s, 3-valued Kleene condition evaluation, `PathTracer`) and M13 (`RiskScore`s, `AssessmentRiskSummary`, lifecycle `RiskView`s, `m13-v2` policy) to provide:

1. **Non-Destructive What-If Mitigation Simulation:** Applies domain-level defensive actions (`FIREWALL_BLOCK`, `PATCH_FINDING`, `DISABLE_SERVICE`, `ISOLATE_ASSET`, `CONDITION_OVERRIDE`) as a deterministic combined scenario without mutating any baseline M8–M13 records.
2. **Mitigated Graph Re-Projection & `PathTracer` Re-Tracing:** Constructs a mitigated `GraphProjection` and runs M12's `PathTracer.trace_paths()` to discover surviving and newly reachable routes (including promoted `alternative_transition`s), while strictly separating:
   - Original baseline path identity and its mitigated status,
   - Newly discovered path identity and its M13 risk, and
   - Protected-target reachability before and after mitigation (`TargetMitigationOutcome`).
3. **Authoritative M13 `m13-v2` Re-Scoring:** Recomputes transition, path, and assessment risk via M13's `score_transition()`, `score_attack_path()`, and `build_assessment_risk_summary()` under `m13-v2`—never fabricating or manually subtracting scores.
4. **Deterministic Remediation Guidance & Stdlib Reporting:** Ranks candidate mitigations deterministically without double-counting multiple M13 `RiskView` records for the same logical attack path, and renders Python-stdlib-only canonical JSON and plain-text reports.

> **Simulation Boundary Notice:** Every M14 simulation, comparison, recommendation, and report carries `VerificationStatus.UNVERIFIED` and explicitly states that **no real system configuration was changed or verified**.

---

## 2. Approved Design Decisions

1. **Path Re-Tracing (`PathTracer`):** M14 must use M12's `PathTracer.trace_paths()` against the mitigated `GraphProjection` to discover surviving and newly reachable routes. Original baseline `path_id`s are preserved for comparison. Newly discovered paths (new `path_id`s) are represented separately and must never be paired 1:1 with baseline paths.
2. **M13 Re-Scoring (`m13-v2`):** Mandatory. M14 must reuse M13's `score_transition()`, `score_attack_path()`, and `build_assessment_risk_summary()` with `m13-v2` policy. Artificial risk scores or manual score subtraction are prohibited.
3. **Reporting (Stdlib Only):** Python standard library only. Support canonical JSON and plain-text reports. Do not add Jinja2, PDF libraries, or any external dependencies.
4. **Recommendation Ranking:** Deterministic multi-key ranking without cost/effort weighting:
   1. Technical risk reduction (descending)
   2. Business risk reduction (descending)
   3. Unique logical paths eliminated or blocked (descending)
   4. `action_type` and stable `action_id` (ascending tie-breakers)
5. **CLI Integration:** Begin as a standalone `src/attack_path_analyzer/remediation/` package API. Consider CLI integration only in the final M14 stage, without modifying closed M1–M13 contracts.

---

## 3. Boundary with M4 (`mitigation.py`) — Avoiding Duplication

M4 (`src/attack_path_analyzer/mitigation.py`) implements graph-theoretic mitigation comparison on `DirectedGraph` via `MitigationScenario` and `compare_mitigation()`. **M14 must not duplicate M4.**

| Aspect | M4 (`mitigation.py`) | M14 (`remediation/`) |
|---|---|---|
| **Graph Abstraction** | Simple `DirectedGraph` (`Node`, `Edge`) | Security-domain layer: `LoadedAssessmentBundle`, `GraphProjection` (`HOST` / `SERVICE`), `TraceableAttackPath` |
| **Mitigation Granularity** | `disabled_nodes`, `disabled_edges` | `FIREWALL_BLOCK`, `PATCH_FINDING`, `DISABLE_SERVICE`, `ISOLATE_ASSET`, `CONDITION_OVERRIDE` |
| **Parallel Transitions** | Not supported (simple graph collapses parallel edges) | First-class: mitigated `RepresentativeTransitionSelector` promotes unblocked alternatives during `GraphProjection.project()` + `PathTracer.trace_paths()` |
| **Condition Semantics** | Closed-world `frozenset[str]` (`M7`) | M12 3-valued Kleene logic (`True`, `False`, `None`) with `check_scenario_conflicts()` |
| **Risk Integration** | None | Consumes and recomputes M13 `RiskScore`s and `AssessmentRiskSummary` (`m13-v2`) |
| **Double-Counting Guard** | N/A | Enforces `(assessment_id, path_id)` logical-path grouping and M13 Revision 7 semantics |

---

## 4. Separating Path Identity, Newly Discovered Paths & Protected-Target Reachability

A baseline `path_id` disappearing (`ELIMINATED`) or becoming `BLOCKED` **must not** automatically imply that its protected target is unreachable, because:
1. A parallel `alternative_transition` promoted to representative produces a **new `path_id`** reaching the same target.
2. Another route in the graph (or a route previously hidden by `max_paths` truncation) may still reach the target.

M14 therefore emits **three distinct comparison structures** inside `DomainMitigationComparison`:

1. **Baseline Path Outcomes (`baseline_path_outcomes`):** Keyed 1:1 by original baseline `(assessment_id, path_id)`:
   - `BLOCKED`: Baseline `path_id` still exists in `mitigated_paths`, and its mitigated M13 view is `RiskView.BLOCKED`.
   - `REDUCED_RISK`: Baseline `path_id` still exists in `mitigated_paths` with lower numeric risk.
   - `UNCHANGED`: Baseline `path_id` still exists in `mitigated_paths` with unchanged status and risk.
   - `ELIMINATED`: Baseline `path_id` is absent from `mitigated_paths` (e.g., a transition was structurally disabled or a parallel alternative replaced a blocked representative).
2. **Newly Discovered Path Outcomes (`newly_discovered_path_outcomes`):** Keyed by new `(assessment_id, path_id)` present in `mitigated_paths` and absent from `baseline_paths`:
   - Status is `PathMitigationStatus.NEWLY_DISCOVERED`, carrying its full M13 `mitigated_group` (`RiskScore` and `dominant_view`).
   - Never paired 1:1 with any eliminated baseline `path_id`.
   - Included in `mitigated_summary` (`build_assessment_risk_summary()`) so assessment-level peak and residual risk reflect newly exposed routes.
3. **Protected-Target Reachability Outcomes (`target_outcomes: tuple[TargetMitigationOutcome, ...]`):** Keyed per protected target `target_node_id`:
   - `TargetReachabilityStatus(str, Enum)`:
     - `STILL_REACHABLE = "still_reachable"`
     - `NO_LONGER_REACHABLE = "no_longer_reachable"`
     - `REACHABILITY_UNKNOWN = "reachability_unknown"`
   - **Exact M12/M1-M2 Determination (No Invented APIs):**
     - M12 `PathTracer.trace_paths(projection, ...)` calls `find_simple_paths(projection.graph, src, tgt, max_paths=max_paths, max_depth=max_depth, context=context, ignore_conditions=(context is None))`. Note that `PathTracer.trace_paths()` discards `PathEnumerationResult.truncated`.
     - To determine target reachability without modifying M12:
       1. A target `T` is **`STILL_REACHABLE`** if at least one `TraceableAttackPath` in `mitigated_paths` ends at `T` (`path.node_ids[-1] == T`) and is **not** refuted (`path.evaluation_status != TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED` and `path.verification_status != VerificationStatus.REJECTED`).
       2. Otherwise (no non-refuted path in `mitigated_paths` reaches `T`): check enumeration completeness across all `(src, T)` pairs via `find_simple_paths(mitigated_projection.graph, src, T, max_paths=max_paths, max_depth=max_depth, ignore_conditions=True).truncated` (from `traversal.py`).
          - If **all** `(src, T)` pairs have `truncated == False` (complete enumeration), then `T` is **`NO_LONGER_REACHABLE`**.
          - If **any** `(src, T)` pair has `truncated == True` (or `max_depth` truncated), completeness cannot be established, so `T` **must** be classified as **`REACHABILITY_UNKNOWN`**.

---

## 5. Handling Path Truncation Safely

- **Detection:** Because `PathTracer.trace_paths()` does not return `truncated`, M14 explicitly checks `find_simple_paths(projection.graph, src, tgt, max_paths=max_paths, max_depth=max_depth, ignore_conditions=True).truncated` for every `(src, tgt)` pair on both `baseline_projection` and `mitigated_projection`.
- **Limitation:** `PathTracer.trace_paths()` enforces `max_paths` and `max_depth` per `(src, tgt)` pair; if `truncated == True`, additional simple paths may exist in the graph.
- **Safety Rules:**
  - `DomainMitigationComparison` records `baseline_enumeration_complete: bool` and `mitigated_enumeration_complete: bool`.
  - If either is `False`, M14 appends explicit truncation warnings to `DomainMitigationComparison.warnings`, marks unreached targets as `REACHABILITY_UNKNOWN` (never `NO_LONGER_REACHABLE`), and **must not** claim complete risk reduction or complete target elimination.

---

## 6. Consuming M13 Risk Scores Without Double Counting (Verified Against Revision 7)

Verified directly against `src/attack_path_analyzer/risk_scoring/scoring.py` (`score_attack_path`, lines 1789–1960+), `src/attack_path_analyzer/risk_scoring/aggregation.py` (`build_assessment_risk_summary`, `prioritize_risks`, `_compute_maxima_for_bucket`), and `tests/test_m13_risk_scoring.py` (`PathViewRevision7Tests`, including `test_path_downstream_isolation_ordering_and_no_double_count` lines 3516–3551):

1. **M13 Revision 7 Single-Record & Precedence Contract:**
   - Under `m13-v2`, `score_attack_path()` emits **one** `RiskScore` per `TraceableAttackPath`, selecting the path's primary view by lifecycle precedence (`scoring.py` lines 1856–1874):
     `REJECTED > SCENARIO > BLOCKED > STRUCTURAL > POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED`
     (with `ACCEPTED` never emitted for M12 paths because `TraceableAttackPath.path_verified == False`).
   - `build_assessment_risk_summary()` indexes path scores by `(path_id, score_view)` (`aggregation.py` lines 243–256) and rejects duplicate `(path_id, score_view)` pairs (`DuplicateIdError` / `InconsistentEndpointMappingError`).
   - Positive-risk presence (`aggregation.py` lines 283–288) is established **only** by `RiskView.ACCEPTED` or `RiskView.POTENTIAL_UNVERIFIED` with `(technical_score_min or 0.0) > 0.0`.
   - `prioritize_risks()` (`aggregation.py` lines 389–435) filters by `score_view` and `contribution_views == (view,)` and skips any record with `min is None` or `max is None`.

2. **M14 `LogicalPathRiskGroup` Rules:**
   - Group all path-level `RiskScore`s by `(assessment_id, path_id)`. One `(assessment_id, path_id)` group is **never** counted as more than one logical attack path.
   - When a group contains one `m13-v2` `RiskScore`, that record is `dominant_score`.
   - If a caller supplies multiple `RiskScore` records for the same `(assessment_id, path_id)` (e.g., multi-view or historical `m13-v1` inputs), `LogicalPathRiskGroup` selects `dominant_score` using M13 Revision 7's exact lifecycle & positive-risk isolation semantics (never `VIEW_ORDER`, which is a display order):
     1. `ACCEPTED` (only when `accepted_eligible=True` and finite bounds exist)
     2. `REJECTED` (ineligible diagnostic; never leaks positive risk)
     3. `SCENARIO` (modeled diagnostic; never leaks positive risk)
     4. `BLOCKED` (refutes feasibility; never leaks positive risk)
     5. `POTENTIAL_UNVERIFIED` with finite bounds (`technical_score_min is not None` and `technical_score_max is not None`)
     6. `POTENTIAL_INCOMPLETE`
     7. `STRUCTURAL`
     8. `POTENTIAL_UNVERIFIED` with `None..None` bounds
   - All records in the group are retained in `all_scores` for auditability.

---

## 7. `DISABLE_SERVICE` and Action Semantics (Grounded in M8–M12 Models)

We inspected `Service` (`security_models.py` lines 570–616), `AttackTransition` (`security_models.py` lines 930–960), `GraphProjection.project()` (`graph_projection.py` lines 390–456), and `synthesizer.py`:

- **Verified `Service` & `AttackTransition` Limitation:**
  - `Service` has `record_id`, `asset_id` (pointing to an `Asset` with `asset_type == "service"`), and `host_id`.
  - `AttackTransition` has `source_asset_id` and `target_asset_id`—it has **no `service_id` field**.
  - A transition maps to a specific `Service` **if and only if** `transition.source_asset_id == service.asset_id` or `transition.target_asset_id == service.asset_id`.
  - **Mandatory `DISABLE_SERVICE` Rule:** `DISABLE_SERVICE` resolves `service_id` $\rightarrow$ `service.asset_id` and **only** disables transitions whose `source_asset_id` or `target_asset_id` equals `service.asset_id`. It **must never** map `service.host_id` to `host.asset_id` to exclude host-level transitions! If no transition in `bundle.transitions` has `service.asset_id` as an endpoint (e.g., transitions were modeled only at host-asset granularity), M14 **rejects** the unsupported service target with `InvalidMitigationTargetError` rather than silently applying a host-wide exclusion.

| Action Type | Target Fields | Exact Effect | Unknown / Edge-Case Behavior |
|---|---|---|---|
| `FIREWALL_BLOCK` | `target_asset_ids`, `target_service_ids`, or `target_transition_ids` | Sets `firewall_blocked=True` and re-evaluates via `evaluate_transition(..., closed_world=False)`. | Checks `get_condition_identifiers(t.condition)`. If `firewall_blocked` is present, `not True -> False` $\rightarrow$ `CONDITIONS_NOT_SATISFIED` even if other vars are `None`. If `t.condition is None` or omits `firewall_blocked`, transition is **unaffected** with an explicit warning. |
| `PATCH_FINDING` | `target_finding_ids` | Matches `set(t.finding_ids) & set(target_finding_ids)`; sets `exploit_mitigated=True` and re-evaluates via `evaluate_transition(..., closed_world=False)`. | Checks `get_condition_identifiers(t.condition)`. If `exploit_mitigated` is present, `not True -> False` $\rightarrow$ `CONDITIONS_NOT_SATISFIED`. If omitted, transition is **unaffected** with a warning. M11 `Finding`s remain unchanged. |
| `DISABLE_SERVICE` | `target_service_ids` | Resolves `Service.asset_id`; excludes transitions with `source_asset_id == service.asset_id` or `target_asset_id == service.asset_id` from mitigated `GraphProjection`. | Never excludes host-asset transitions; raises `InvalidMitigationTargetError` if `service_id` is unknown or has no service-asset-linked transitions. |
| `ISOLATE_ASSET` | `target_asset_ids` | Excludes transitions with `source_asset_id` or `target_asset_id` in `target_asset_ids` from mitigated `GraphProjection`. | Rejects `AssessmentEntryPoint` assets and protected target assets with `InvalidMitigationTargetError`. |
| `CONDITION_OVERRIDE` | `target_transition_ids`, `condition_overrides` | Evaluates `evaluate_transition(t, context=..., closed_world=False, empirical_facts=...)`. | Enforces `check_scenario_conflicts()`; raises `MitigationConflictError` on contradiction. Unset vars remain `None` (`EVALUATION_INCOMPLETE`). |

---

## 8. Deterministic Multi-Action Behavior

When a `DomainMitigationScenario` contains multiple `MitigationAction`s:
1. **Combined Scenario:** All actions are applied together as **one combined scenario** against a fresh copy of baseline transitions (never sequentially mutating intermediate projections).
2. **Duplicate Actions:** Identical actions (same `action_id`) are deduplicated deterministically during scenario evaluation.
3. **Overlapping Targets:** Structural exclusions (`DISABLE_SERVICE`, `ISOLATE_ASSET`) form the **set union** of excluded `transition_id`s. Condition-modifying actions merge per-transition `{var: bool}` contexts.
4. **Contradictory Condition Overrides:** If two actions assign conflicting Boolean values to the same variable on the same transition (e.g., `firewall_blocked=True` and `firewall_blocked=False`), or contradict `empirical_facts` via `check_scenario_conflicts()`, M14 fails closed with `MitigationConflictError`.
5. **Order Independence:** Because structural exclusions are a set union, condition contexts are a conflict-checked merge, and transitions are sorted by `transition_id` before `GraphProjection.project()`, **action input order never alters the simulation result**.

---

## 9. Mitigated Projection, `PathTracer` Re-Tracing & M13 Re-Scoring

1. Build `mitigated_transitions` from `bundle.transitions` (excluding structurally disabled transitions, re-evaluating condition-modified transitions with `evaluate_transition()`).
2. Build `mitigated_projection = GraphProjection.project(..., transitions=mitigated_transitions, granularity=baseline_projection.granularity, selection_policy=mitigated_selector)`:
   - `mitigated_selector` (`RepresentativeTransitionSelector`) prioritizes non-blocked transitions:
     `(0 if t.evaluation_status != TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED else 1, 0 if t.condition is None else 1, t.label, t.transition_id)`.
   - Thus unblocked `alternative_transition`s are promoted to representative (yielding a `NEWLY_DISCOVERED` path in `PathTracer.trace_paths()`), whereas all-blocked edges remain `CONDITIONS_NOT_SATISFIED` so M13 scores them as `RiskView.BLOCKED`.
3. Run `mitigated_paths = PathTracer.trace_paths(mitigated_projection, ...)` with identical `entry_point_ids`, `target_ids`, `max_paths`, and `max_depth`.
4. Check truncation via `find_simple_paths(..., ignore_conditions=True).truncated` per `(src, tgt)` pair.
5. Re-score mitigated transitions (`score_transition()`), mitigated paths (`score_attack_path()`), and rebuild `mitigated_summary` (`build_assessment_risk_summary()`) using `m13-v2`.

---

## 10. Data Models, Module Structure & Public APIs

- **Deterministic IDs:** Reuse `stable_id(payload, prefix="m14-...")` from `risk_scoring/canonical.py` (`m14-action`, `m14-scenario`, `m14-comparison`, `m14-recommendation`). `assessment_id` and `path_id` retain RFC 4122 UUIDv4.
- **Verification Status:** `VerificationStatus.UNVERIFIED` on `DomainMitigationComparison` and `RemediationRecommendation`, paired with `simulation_disclaimer`.
- **Models (`remediation/models.py`):** `MitigationActionType`, `PathMitigationStatus`, `TargetReachabilityStatus`, `MitigationAction`, `DomainMitigationScenario`, `LogicalPathRiskGroup`, `PathMitigationOutcome`, `TargetMitigationOutcome`, `DomainMitigationComparison`, `RemediationRecommendation`.
- **Module Layout (`src/attack_path_analyzer/remediation/`):** `__init__.py`, `errors.py`, `models.py`, `grouping.py`, `simulator.py`, `comparator.py`, `recommender.py`, `reporting.py`.
- **Public Functions:** `group_path_scores_by_logical_path`, `validate_mitigation_scenario`, `simulate_domain_mitigation`, `generate_candidate_mitigations`, `recommend_remediations`, `render_mitigation_text_report`, `render_mitigation_json_report`.

---

## 11. Staged Implementation Plan & Acceptance Criteria

| Stage | Scope | Key Deliverables | Exit Gate |
|---|---|---|---|
| **Stage 1 (Recommended First Stage)** | Errors, Models & Logical-Path Grouping | `remediation/__init__.py`, `errors.py`, `models.py`, `grouping.py` + unit tests | Revision 7 `LogicalPathRiskGroup` precedence, `stable_id("m14-...")`, and double-counting tests pass |
| **Stage 2** | Mitigated Projection, `PathTracer` Re-Tracing, Truncation & M13 Re-Scoring | `simulator.py` (`mitigated_selector`, `DISABLE_SERVICE` guard, multi-action merge, `PathTracer.trace_paths()`, `find_simple_paths` truncation check, M13 `m13-v2` re-scoring) | Parallel-alternative promotion, `DISABLE_SERVICE` host-isolation guard, conflict rejection, and `m13-v2` re-scoring verified |
| **Stage 3** | Comparator, Target Reachability & Recommender | `comparator.py` (baseline vs. `NEWLY_DISCOVERED` vs. `TargetMitigationOutcome`), `recommender.py` (4-key ranking) | Blocked-original-with-surviving-alternative test, truncation-to-`REACHABILITY_UNKNOWN` test, and 4-key ranking tests pass |
| **Stage 4** | Stdlib Reporting, Optional CLI & Final Verification | `reporting.py` (canonical JSON + plain text), optional additive CLI hook, full M8–M14 integration suite | Full suite passes; `compileall` clean; M1–M13 unchanged |
