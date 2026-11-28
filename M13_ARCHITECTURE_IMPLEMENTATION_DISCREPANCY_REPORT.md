# M13 Architecture–Implementation Discrepancy Report

**Status:** Proposal only; no source, test, README, or M13 report changes made.
**Audit basis:** Independent static inspection of the approved M13 plan, the M13
implementation report, current source, and named tests. Tests were inspected but
not executed for this proposal.

## 1. Executive summary

The approved architecture and current `score_attack_path()` implementation are
not behaviorally aligned. The path-level `path_verified=False` invariant and
fail-closed required-component behavior are implemented. However, the scorer
selects one view and returns one record; it does not select path-level
`BLOCKED` or `POTENTIAL_INCOMPLETE` views. Its current selection order is
`REJECTED` → `SCENARIO` → `STRUCTURAL` → `POTENTIAL_UNVERIFIED`. The plan calls
for separate records for applicable views, specifies blocked/incomplete
component handling, and specifies a view-specific verification status.

Independent review also found that the scorer sets every returned path
`RiskScore.verification_status` to `UNVERIFIED`, including a `REJECTED` view.
That conflicts with the plan’s rule that rejected scores are `REJECTED`. The
plan’s intended view applicability and precedence for overlapping path states
are not fully specified, so implementation should not begin until that matrix
is approved.

**Recommendation: Option A — implement the approved architecture**, subject to
explicitly resolving the view applicability/precedence questions in §10. Keep
the tuple-returning API and existing data model, but accept that successful
calls may return multiple per-view records. The existing summary and scoring
models appear capable of holding those records; downstream behavior and
external callers still require regression and compatibility review.

## 2. Independently reproduced findings

| Finding | Source-level result |
|---|---|
| Accepted boundary | `TraceableAttackPath` rejects `path_verified=True`; the scorer always builds a path score with `accepted_eligible=False` and `path_verified_false` reasons. See [`TraceableAttackPath`](src/attack_path_analyzer/attack_transitions/models.py#L505), [`score_attack_path()`](src/attack_path_analyzer/risk_scoring/scoring.py#L1714), and M13 tests `test_N10_all_verified_hops_with_path_verified_false_never_accepted` and `test_P14_path_component_view_composition_and_fallback_rules`. The plan agrees (§8.3). |
| Current selected views | The scorer selects only `REJECTED`, `SCENARIO`, `STRUCTURAL`, or `POTENTIAL_UNVERIFIED` at [`scoring.py`](src/attack_path_analyzer/risk_scoring/scoring.py#L1750). `BLOCKED` and `POTENTIAL_INCOMPLETE` are absent from this selection. |
| Output cardinality | A successful call returns `(path_score,)` at [`scoring.py`](src/attack_path_analyzer/risk_scoring/scoring.py#L1929). The plan instead says to emit separate records for each applicable view (§8.3). |
| Representative-only path reduction | `derive_path_aggregates()` reduces only `hop.representative_transition`; any rejected representative makes path verification rejected, while alternatives do not enter those aggregates ([`attack_transitions/models.py`](src/attack_path_analyzer/attack_transitions/models.py#L338)). |
| Required support | Missing component views raise `MissingPathComponentViewError`; invalid required support raises the same error with `invalid_required_support`. The only cross-view fallback is from accepted to potential-unverified, subject to the source checks ([`scoring.py`](src/attack_path_analyzer/risk_scoring/scoring.py#L1772)). |
| Rejected score status | The path scorer passes `verification_status=UNVERIFIED` to `_build_score()` for every selected view, including `REJECTED` ([`scoring.py`](src/attack_path_analyzer/risk_scoring/scoring.py#L1907)). The plan says rejected is always `REJECTED` (§5.4). |
| Test/report alignment | M13 test `test_P14_path_component_view_composition_and_fallback_rules` exercises the accepted-component fallback for one ordinary path. It does not cover the full P14 matrix listed in the plan. The implementation report lists P14 as path-component fallback coverage but does not establish the omitted view cases ([`M13_IMPLEMENTATION_REPORT.md`](docs/M13_IMPLEMENTATION_REPORT.md#L24)). |

### Current implementation precedence

`derive_path_aggregates()` reduces evaluation status from representative hops:
any `CONDITIONS_NOT_SATISFIED` hop yields that path status; otherwise an
`EVALUATION_INCOMPLETE` or `NOT_EVALUATED` hop yields
`EVALUATION_INCOMPLETE`; otherwise all satisfied yields
`CONDITIONS_SATISFIED`. Separately, any rejected representative yields
`VerificationStatus.REJECTED`. `is_structural_only` is true whenever the
aggregate is not conditionally feasible, and `is_hypothetical` is true if any
representative transition is modeled ([`derive_path_aggregates()`](src/attack_path_analyzer/attack_transitions/models.py#L360)).

The scorer then applies this order:

1. Path verification is rejected → `REJECTED`.
2. Otherwise hypothetical → `SCENARIO`.
3. Otherwise structural-only → `STRUCTURAL`.
4. Otherwise → `POTENTIAL_UNVERIFIED`.

Consequently, a rejected representative outranks scenario/structural flags; a
modeled path outranks structural-only; and blocked or incomplete evaluation
states are collapsed to `STRUCTURAL` unless the path is also hypothetical or
rejected. Dimension-level incompleteness does not change the view selection:
the score can have incomplete numeric status while its view is
`POTENTIAL_UNVERIFIED`. Invalid support is checked after selecting a view and
raises rather than becoming an incomplete or rejected score.

## 3. Requirement-to-implementation comparison

| Approved architectural requirement | Actual implementation behavior | Existing test coverage | Compliance | Required correction |
|---|---|---|---|---|
| `path_verified=False` prevents accepted path risk (§8.3). | Always marks the emitted path score ineligible for accepted; the path model prevents setting the flag true. | M13 `test_N10_all_verified_hops_with_path_verified_false_never_accepted`; `test_P14_path_component_view_composition_and_fallback_rules`; M12 `test_t33_decoupling_all_hops_verified_from_path_verified`. | **Compliant** | Preserve this invariant; no accepted fallback for the path itself. |
| A blocked representative path uses `BLOCKED` and requires exact blocked component scores (§2.3.6, §8.3). | A not-satisfied representative makes the path structural-only. The scorer selects `STRUCTURAL`, not `BLOCKED`; a supplied blocked component does not match the requested view and fails as missing. | M12 `test_t32_blocked_structural_path_aggregation` verifies the path flags, not M13 path scoring. M13 `test_transition_evaluation_statuses` checks transition-level blocked scoring only. No M13 path blocked-view test found. | **Noncompliant** | Distinguish blocked aggregate status from generic structural-only and select exact `BLOCKED` components per the approved rule. |
| A path with incomplete dimensions can be represented as `POTENTIAL_INCOMPLETE`; every required hop needs exact incomplete components and no fallback (§2.3.6, §8.3). | There is no `POTENTIAL_INCOMPLETE` selection. A feasible path defaults to `POTENTIAL_UNVERIFIED` even if resulting dimensions make numeric status incomplete; incomplete evaluation flags produce structural-only. | M12 `test_t31_incomplete_structural_path_aggregation` verifies path aggregates. M13 `test_N13_path_fails_closed_on_invalid_representative_component_support` tests an invalid-support error, not incomplete-view composition. No M13 path PI test found. | **Noncompliant** | Define incomplete-view applicability, select it where required, require exact PI component scores, and retain fail-closed behavior. |
| Emit separate path records for each applicable view (§2.4, §8.3). | One view is selected and one record returned per successful call. | M13 path tests generally inspect `[0]` or the sole view; none establishes multi-view output. | **Noncompliant** | Enumerate approved applicable views and build a distinct score for each. First define what makes multiple views applicable to the same path. |
| Rejected representative produces a rejected path; rejected alternatives do not replace/reject the representative (§2.3.6, §8.3). | Any rejected representative causes aggregate path verification to be `REJECTED`, which wins in scorer precedence. Alternatives do not affect aggregate classification. | M12 `test_t29_path_aggregation_with_included_rejected_transition` covers one rejected representative. No M13 path-scoring test covers a rejected representative or rejected alternative. | **Classification compliant; M13 scoring coverage gap** | Add M13 tests for a rejected representative in a multi-hop path and a rejected alternative beside a non-rejected representative. Preserve alternate identity as explicit provenance as required by the plan. |
| Rejected scores have `verification_status=REJECTED`; blocked/structural retain the status that produced the diagnostic (§5.4). | Every path score is built with `verification_status=UNVERIFIED`, regardless of requested view or path status. | No M13 path test asserts returned verification status for rejected, blocked, or structural views. M12 T29 asserts only the path model’s rejected status. | **Noncompliant** | Derive the score’s verification status from the relevant path/view semantics; test all diagnostic views. |
| Missing or invalid required representative component fails closed (§2.3.6, §8.3). | Missing exact view raises `MissingPathComponentViewError`; invalid required support raises with `invalid_required_support`. The accepted fallback is limited to potential-unverified and validated conditions. | M13 `test_N13_path_fails_closed_on_invalid_representative_component_support`; `test_path_with_fallback_provenance`; P14 fallback case. | **Compliant** | Preserve errors and permitted fallback boundary; test each new view has no fallback. |
| Path technical/business calculation remains path-scoped (§4.1.1). | Bottleneck math aggregates the selected per-hop components; path impact is resolved once by `("path", path_id)`, never from an asset impact. | M13 `test_N08_N09_three_hop_path_bottleneck_and_rounding`; `test_path_scoring_ignores_asset_level_impact`. No tests cover path impact across multiple output views. | **Core behavior compliant; multi-view coverage gap** | Reuse the same validated path-scoped impact for each applicable view, calculate each score using that view’s exact component set, and test that asset impact is never substituted. |

### View applicability remains underspecified

The plan specifies component requirements per requested view and says to emit
records for each applicable view, but it does not give a complete rule for
which views coexist on one `TraceableAttackPath`. It also does not fully settle
mixed cases such as modeled + blocked, blocked + incomplete, or whether a path
can have both `POTENTIAL_UNVERIFIED` and `POTENTIAL_INCOMPLETE` records. The
current code’s precedence is clear, but it is not a substitute for approving
these architectural rules.

## 4. Existing test coverage and gaps

**M13 path-scoring coverage inspected:**

- `test_P14_path_component_view_composition_and_fallback_rules`: ordinary
  satisfied path, accepted component fallback, non-accepted output.
- `test_N08_N09_three_hop_path_bottleneck_and_rounding`: bottleneck arithmetic.
- `test_path_scoring_ignores_asset_level_impact`: path business impact does not
  inherit an asset impact.
- `test_path_with_fallback_provenance`: fallback metadata.
- `test_N13_path_fails_closed_on_invalid_representative_component_support`:
  invalid required component error.
- `test_N10_all_verified_hops_with_path_verified_false_never_accepted`:
  accepted exclusion.

**M12 path-aggregate coverage inspected:**

- `test_t29_path_aggregation_with_included_rejected_transition`
- `test_t31_incomplete_structural_path_aggregation`
- `test_t32_blocked_structural_path_aggregation`
- `test_t33_decoupling_all_hops_verified_from_path_verified`

These establish model aggregates, not M13 path score views. The M13 suite has
no direct scorer tests for `BLOCKED`, `POTENTIAL_INCOMPLETE`, scenario/blocked
precedence, mixed-view path output, returned rejected verification status,
rejected alternatives in path-score provenance, or multiple records for one
path. The plan’s P14 coverage list ([plan](docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md#L2135))
is materially broader than the existing P14 test body.

## 5. Option A — implement the approved architecture

**Scope estimate**

1. Update `score_attack_path()` to determine all applicable views from the
   approved path/view matrix, resolve exact component scores independently for
   each view, apply only the approved potential-unverified fallback, and build
   one `RiskScore` per applicable view.
2. Correct path `verification_status` handling, including `REJECTED` output,
   and preserve explicit rejected-alternative provenance without allowing
   alternatives to select or replace a representative.
3. Keep path-impact validation and bottleneck calculations path-scoped and
   repeat them per view over that view’s component scores. Preserve errors for
   missing/invalid required representative components.
4. Add focused regression cases listed in §9. No data-model or function
   signature change appears necessary if `RiskScore`’s existing fields can
   represent each view and its component provenance.

**Compatibility and downstream effects**

- The signature already returns `tuple[RiskScore, ...]`, so multi-record output
  does not require a type/signature change. It is nevertheless a behavioral
  change: callers assuming one element may ignore new applicable scores.
- `RiskScore.score_id` includes `score_view`, component score IDs/views, and
  source digests in the stable identity payload ([`_build_score()`](src/attack_path_analyzer/risk_scoring/scoring.py#L417)).
  Different views therefore naturally get distinct IDs. Adding view records
  changes assessment/summary IDs and per-view maxima, as expected.
- `build_assessment_risk_summary()` indexes path records by `(subject_id,
  score_view)` and computes maxima for each `VIEW_ORDER` value. It already
  permits one path ID in distinct views and rejects duplicate records for the
  same path/view ([`aggregation.py`](src/attack_path_analyzer/risk_scoring/aggregation.py#L243)).
- `prioritize_risks()` filters by the requested view and one-view
  `contribution_views`; it is structurally compatible with separate records
  ([`aggregation.py`](src/attack_path_analyzer/risk_scoring/aggregation.py#L389)).
- Serialization is generic for M13 dataclasses/enums, so no schema change is
  indicated by adding more `RiskScore` records ([`serialization.py`](src/attack_path_analyzer/risk_scoring/serialization.py#L19)).
- Existing source search found `score_attack_path()` called only in its M13
  tests within this repository. External callers and persisted consumer
  expectations remain unknown. A calculation-version change and release note
  should be considered because classification and output cardinality alter
  score/summary identities and results.

## 6. Option B — approve a narrower architecture

Option B would revise the approved plan to codify the current single-view
classifier and return cardinality, rather than implement blocked and
incomplete path views. The revised contract would need to say explicitly:

- blocked, not-evaluated, and evaluation-incomplete paths are reported as
  `STRUCTURAL` (unless scenario or rejection takes precedence);
- incomplete dimension status does not select `POTENTIAL_INCOMPLETE`;
- each successful path-scoring call emits one view only;
- a rejected path score’s `verification_status` is either corrected to
  `REJECTED` or the plan’s rejected-status rule is explicitly withdrawn;
- how rejected alternatives are exposed as provenance.

This option preserves current output cardinality and minimizes implementation
work, but removes promised classification distinctions. In particular,
consumers cannot separate blocked from structural-only paths or discover an
incomplete path through the `POTENTIAL_INCOMPLETE` bucket. Risk dimensions may
still report incomplete numeric status under a different view, which is not
equivalent to the planned lifecycle view. The approved M13 plan, README, and
future M14 contract would need coordinated revisions; approval criteria must
not be treated as already narrowed.

## 7. M14 implications

No dedicated M14 design/implementation plan was found in `docs`; the available
M14 reference is a milestone dependency/roadmap. Therefore the following are
integration implications, not claims about an approved M14 contract:

- M14 should consume path scores by explicit view, not treat a path ID as
  having one universal score. It should define which views can drive mitigation
  ranking and which are diagnostic only.
- Blocked, structural, scenario, rejected, and incomplete paths have different
  operational meanings. Collapsing blocked/incomplete into structural can
  mislead mitigation selection or explainability; scoring them separately
  improves gating and reporting.
- A `path_verified=False` path must remain ineligible for accepted risk.
  M14 must not promote a scenario, rejected path, or invalid-support path into
  an actionable verified path.
- Multiple view scores for one path are alternate classifications/evidence
  records, not independent attack paths. M14 must avoid double-counting them
  as separate path exposures.
- Path scores have `context_asset_id=None`; current asset summaries are not a
  substitute for consuming path-level maxima. M14 should associate mitigation
  candidates with path/transition identities and their explicit provenance.

## 8. Recommended resolution

**Recommend Option A**, conditional on written approval of the view matrix.

It best preserves the approved requirements, makes `BLOCKED` and
`POTENTIAL_INCOMPLETE` machine-readable instead of conflating them with
structural paths, and gives M14 a stable lifecycle contract. Existing tuple
shape, `RiskScore`, summary indexing, per-view maxima, prioritization, and
generic serialization provide a reasonable compatibility base. The primary
compatibility risk is changed output cardinality and classification, which
should be handled as an intentional behavior/version change—not hidden behind
the existing API type.

Option B is viable only if the product owner explicitly accepts reduced
classification fidelity and updates the approved plan and dependent
documentation before implementation.

## 9. Proposed implementation and regression-test scope

No implementation is performed in this report. After approval, the likely
focused scope is:

- **Source:** `src/attack_path_analyzer/risk_scoring/scoring.py`; update
  `score_attack_path()` and only the directly related identity/provenance
  construction if needed. Avoid changing public signatures or models unless a
  separately approved requirement proves they are insufficient.
- **Tests:** `tests/test_m13_risk_scoring.py`; add a small table-driven matrix
  around one/multi-hop paths and exact component-score views.
- **Required cases:** successful blocked path; incomplete-dimension path;
  incomplete/not-evaluated evaluation; rejected representative among ordinary
  representatives; rejected alternative only; modeled + structural/blocked;
  rejected + modeled; invalid support and missing exact view per requested
  view; accepted-to-potential-unverified fallback guard; one versus multiple
  output records; returned `verification_status`; exact path impact reused
  across applicable views; asset impact not substituted.
- **Downstream regression:** summary indexing/maxima for same path in distinct
  views; no duplicate path/view records; prioritization remains view-isolated;
  distinct deterministic score IDs per view; serialization round-trip and
  summary identity change when view records change.
- **Versioning/docs:** determine whether to increment the scoring
  `calculation_version`; then update the approved architecture and user-facing
  path-view documentation after implementation is approved. The three M13
  reports are outside the scope of this proposal and must not be changed
  without separate authorization.

## 10. Explicit approval decisions required before implementation

1. **Resolution direction:** approve Option A (recommended) or Option B.
2. **Applicable-view matrix:** can one path emit multiple views? If so, define
   whether `POTENTIAL_UNVERIFIED` and `POTENTIAL_INCOMPLETE` may coexist and
   when each is applicable.
3. **Precedence:** confirm whether rejection always wins; whether scenario
   outranks blocked/incomplete/structural; how blocked conditions differ from
   generic structural-only; and whether a conditionally feasible path with
   incomplete dimensions is `POTENTIAL_INCOMPLETE`.
4. **Failure semantics:** confirm that invalid required support remains an
   exception (not a `POTENTIAL_INCOMPLETE` or `REJECTED` record) and that each
   non-fallback view requires exact component-view matches.
5. **Status/provenance:** confirm rejected path scores report
   `verification_status=REJECTED`, define blocked/structural status propagation,
   and require rejected alternatives to be explicitly identifiable without
   affecting representative classification.
6. **Path impact:** confirm one path-scoped impact is reused independently for
   every emitted view, with asset-level impacts never substituted.
7. **Compatibility/versioning:** approve the output-cardinality behavior
   change, treatment of downstream callers, and whether `calculation_version`
   must change.
8. **M14 contract:** identify which path views M14 may use for mitigation
   ranking and how multiple view records for one path must avoid double-counting.

**Stop condition:** No source, test, README, M13 report, backup, or M14 change
has been made. Implementation remains blocked on the approvals above.
