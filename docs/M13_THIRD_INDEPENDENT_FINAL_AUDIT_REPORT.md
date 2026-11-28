# M13 Third Independent Final Audit Report

**Audit date:** 2026-11-28\
**Scope:** Current working tree, M13 source, tests, specifications, reports, and verification commands\
**Verdict:** **APPROVED — all blocking findings resolved**

## 1. Audit methodology

This audit was performed independently against the current working tree. I read:

- `docs/M13_INDEPENDENT_FINAL_AUDIT_REPORT.md`
- `docs/M13_FINAL_AUDIT_CORRECTION_REPORT.md`
- `docs/M13_SECOND_INDEPENDENT_FINAL_AUDIT_REPORT.md`
- `docs/M13_FINAL_DOCUMENTATION_CORRECTION_REPORT.md`
- the Revision 7 plan and path-view specification
- the current implementation and `PathViewRevision7Tests`

I inspected `score_attack_path()`, `_validate_path_component_score()`, the
component-score indexing and resolution paths, `build_assessment_risk_summary()`,
and `prioritize_risks()`. I searched all M13 documentation for contradictory
Scenario rules, stale execution claims, approval-status conflicts, and counts
presented as current. No source, test, plan, report, or Git-state mutation was
performed by this audit other than creating this report.

## 2. Resolution status of original findings

| Finding | Status | Independent evidence |
|---|---|---|
| CRITICAL-1: exact Scenario components could produce numeric Scenario paths | **RESOLVED** | `scoring.py:1858-1861` unconditionally sets `diagnostic_only=True` for modeled paths; `scoring.py:1990` guards numeric aggregation with `if not diagnostic_only`. |
| HIGH-2: path component metadata and identity were not validated | **RESOLVED** | `_validate_path_component_score()` at `scoring.py:1735-1786` validates type, assessment, endpoint role, granularity, and Mapping-key identity. It is called for every Mapping entry (`1814-1817`), every Iterable entry (`1820`), and every resolved component (`1963`). |
| MEDIUM-3: Revision 7 approval and Scenario specification conflicted | **RESOLVED** | The plan and normative specification both identify Revision 7 as approved and retain Revision 6 history. Current Scenario wording is unconditionally diagnostic-only. |
| LOW-4: adversarial Scenario and identity-validation coverage was incomplete | **RESOLVED** | `PathViewRevision7Tests` now contains 20 tests, including the exact-Scenario test and both newly requested adversarial tests. |

### Scenario-path reproduction

I supplied exact `RiskView.SCENARIO` component scores for every representative
hop, including positive `56.25..56.25` technical and business bounds, through
the current `score_attack_path()` API. The independent result was:

| Result | Observed value |
|---|---|
| Primary view | `scenario` |
| Technical bounds | `None..None` |
| Business bounds | `None..None` |
| Technical status / band | `unavailable` / `unavailable` |
| Numeric result kind | `unavailable` |
| Component score IDs | `()` |
| `prioritize_risks(..., view=SCENARIO)` | empty tuple |
| Assessment Scenario maximum | `None` |
| Assessment exclusion | path score ID present in `excluded_score_ids` |

The corresponding regression test also covers the exact Mapping arrangement.
The implementation does not require Scenario components for the diagnostic
path, so adding, omitting, or rearranging supplied Scenario components cannot
turn the path into a numeric record. Extra supplied scores do not alter that
invariant.

`aggregation.py:54-91` has generic bounded-score handling for the Scenario
bucket, but the only current path-construction flow produces Scenario records
with unavailable bounds. `prioritize_risks()` additionally rejects any record
with a `None` bound (`aggregation.py:399-406`). Thus no Scenario path emitted by
`score_attack_path()` can contribute to numeric prioritization or maxima.

### Component identity validation

The current helper fails closed as follows:

- wrong `assessment_id`: `CrossAssessmentScoreError`;
- wrong `subject_type`: `InconsistentEndpointMappingError` for both Mapping and
  Iterable inputs;
- wrong `subject_id`, `context_asset_id`, or `score_view` under a Mapping key:
  `InconsistentEndpointMappingError`;
- wrong `endpoint_role` or `projection_granularity`:
  `InconsistentEndpointMappingError` for both input forms;
- wrong `subject_id`, `context_asset_id`, or `score_view` in an Iterable is
  indexed under its actual identity and cannot satisfy the requested hop key,
  so resolution fails closed with `MissingPathComponentViewError`;
- malformed Mapping keys and valid scores placed under incorrect transition or
  asset keys: `InconsistentEndpointMappingError`.

The existing metadata mismatch test exercises assessment, subject, context,
endpoint role, granularity, and view cases. The two new tests explicitly prove
both Mapping and Iterable behavior for wrong `subject_type`, preserve valid
Mapping/Iterable behavior, and reject wrong-transition, wrong-asset, and
malformed Mapping keys. The targeted class and both new tests pass.

## 3. Documentation consistency

### Architecture and implementation plan

`docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md`:

- identifies Revision 7 as the approved specification at lines 3-7;
- states at line 318 that Scenario paths are always diagnostic-only, never
  numerically aggregate Scenario components, and retain unavailable bounds;
- contains the corrected §8.5 wording at lines 1989-1990; and
- preserves Revision 6 history and records final status `APPROVED — REVISION 7`
  in the revision history.

The former unqualified statement that a Scenario score is numerically retained
is absent from the current plan. Other references to Scenario ranking are
consistent with separate diagnostic buckets and no numeric Scenario value.

### Normative path-view specification

`docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md`:

- is marked `Approved normative specification (Revision 7)` at lines 3-4;
- identifies Revision 6 as the historical baseline;
- states in the case matrix that Scenario is always diagnostic-only;
- distinguishes approved/planned matrix requirements from the 20 implemented
  and executed `PathViewRevision7Tests` at lines 346-349; and
- retains the approved Revision 7 decisions and acceptance criteria.

The obsolete “no tests have been implemented or run” claim is absent. The
remaining uses of “proposed” describe matrix names or the historical baseline,
not the current approval status or execution result.

### Implementation and verification reports

`docs/M13_IMPLEMENTATION_REPORT.md` labels the 88/1,213 material as
**Historical Revision 6 Verification Summary (Superseded by Section 8)** and
reports the current Revision 7 result as 108 M13 tests, 20 Revision 7 path
tests, and 1,233 full-project tests. `docs/M13_FINAL_VERIFICATION_REPORT.md`
likewise presents the Revision 7 counts first and labels the Revision 6 block
as historical and superseded. `README.md`, `M13_CORRECTION_REPORT.md`, and the
documentation correction report use the same current counts.

The earlier audit and correction reports naturally retain their prior
106/1,231 and 88/1,213 snapshots as historical audit evidence; they are not
current verification claims. No current-status M13 document presents those
numbers as the final Revision 7 result. No contradictory current Scenario rule
or incorrect current approval status was found.

## 4. New regression-test quality

The new tests are not vacuous:

- `test_path_component_validation_rejects_wrong_subject_type` constructs a
  `RiskScore` with `subject_type="finding"`, asserts the expected exception in
  both Iterable and Mapping forms, then proves valid forms produce the same
  score ID.
- `test_path_component_validation_rejects_valid_score_with_incorrect_mapping_key`
  uses an otherwise valid transition score under a wrong transition ID, a
  wrong context asset ID, and a malformed two-element key, asserting
  `InconsistentEndpointMappingError` for each.

The test bodies therefore exercise the intended identity checks rather than
passing because of unrelated missing-score or assessment failures.

## 5. Verification results

All commands used the existing `.venv` and `PYTHONPATH=src` where applicable.

| Verification | Result | Exit |
|---|---:|---:|
| Dedicated M13 suite | 108 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PathViewRevision7Tests` | 20 passed, 0 failures, 0 errors, 0 skipped | 0 |
| Full project suite | 1,233 passed, 0 failures, 0 errors, 0 skipped | 0 |
| Reporting + security serialization smoke | 92 passed | 0 |
| M13 serialization round-trip smoke | 4 passed | 0 |
| Python compilation (`compileall -q main.py src tests`) | clean | 0 |
| CLI help (`main.py --help`) | help displayed | 0 |
| `git diff --check` | no whitespace errors; existing LF/CRLF warning for `graph_projection.py` | 0 |

## 6. Preservation checks

- `scoring.py` and `aggregation.py` contain the corrected implementation and
  show no evidence of modification during the final documentation-correction
  pass. Their filesystem timestamps precede the final documentation correction
  report; the M13 source directory is untracked in the existing working tree,
  so Git cannot provide a historical diff for those files.
- The pre-existing working-tree changes remain present: `README.md`,
  `docs/algorithms.md`, `src/attack_path_analyzer/__init__.py`,
  `graph_projection.py`, and `traversal.py`, plus the pre-existing untracked
  M10-M13 source, test, fixture, report, and backup artifacts.
- No M8-M12 source or test file was changed by this audit. No commit, push,
  reset, stash, clean, or other Git-state operation was performed.
- Reporting and serialization compatibility remain intact under the smoke
  tests above.

## 7. Newly discovered defects

No critical, high-severity, or blocking documentation defects were discovered.
The generic aggregation code is intentionally defensive for arbitrary
`RiskScore` objects, but the path-scoring invariant prevents a bounded Scenario
path record from being generated. This does not provide a bypass through
`score_attack_path()` or any tested Mapping/Iterable input arrangement.

## 8. Final verdict

**APPROVED.** The original critical and high-severity findings are resolved in
the actual implementation, the required adversarial tests exercise the intended
failure paths, Revision 7 documentation is internally consistent with the
unconditional Scenario diagnostic-only rule, and the complete verification
matrix passes at the expected 108 / 20 / 1,233 counts.
