# M13 Second Independent Final Audit Report

Audit date: 2026-11-28

## 1. Audit scope and methodology

This audit independently reviewed the correction claims in:

- `docs/M13_INDEPENDENT_FINAL_AUDIT_REPORT.md`
- `docs/M13_FINAL_AUDIT_CORRECTION_REPORT.md`

The current implementation, tests, M13 specifications, correction/final reports, README, downstream aggregation, serialization, and necessary path-model dependencies were inspected. The original Scenario defect was re-exercised with exact Scenario component scores supplied through multiple input arrangements. Component identity validation was checked in both Mapping and Iterable forms, including metadata mismatches and incorrect keys. The mandated test, compilation, whitespace, CLI, reporting, and serialization commands were run in the repository’s `.venv` with `PYTHONPATH=src` where required.

No source, test, plan, report, README, or Git state was modified by this audit. This report is the only file created by this audit.

## 2. Executive verdict

**NOT APPROVED**

The two executable defects identified by the first audit are resolved and independently verified. However, Revision 7 documentation is not fully consistent: the architecture plan still contains wording that a Scenario score is numerically retained, and the normative specification still labels its regression matrix as proposed and not implemented/run. The correction report’s claim that all documentation was reconciled is therefore not fully supported. Approval is withheld until those blocking source-of-truth inconsistencies are removed or explicitly reclassified as historical text.

## 3. Status of the four original findings

| Original finding | Status | Independent result |
|---|---|---|
| CRITICAL-1 — Numeric Scenario aggregation | **RESOLVED** | Scenario is unconditionally diagnostic-only in `score_attack_path()`; adversarial mapping, iterable, and extra-score arrangements produced no numeric bounds. |
| HIGH-2 — Unvalidated component score metadata | **RESOLVED for the specified contract** | `_validate_path_component_score()` is called for every Mapping and Iterable entry and again for each resolved component. Mismatched assessment, type, subject, context, role, granularity, view, and Mapping key cases fail closed. |
| MEDIUM-3 — Revision 7 approval and Scenario-rule inconsistency | **PARTIALLY RESOLVED** | Headers and primary Scenario rules are corrected, but residual contradictory/stale wording remains at `M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:1989` and `M13_PATH_VIEW_SPECIFICATION_REVISION.md:346`. |
| LOW-4 — Missing adversarial regression coverage | **RESOLVED in core behavior; minor coverage gap remains** | The two claimed tests were added and pass. They genuinely exercise exact Scenario components and Mapping/Iterable metadata mismatches, but do not separately assert `subject_type` mismatch or an independently malformed Mapping key. The implementation handles those cases correctly on inspection. |

## 4. Scenario-path verification

### Implementation review

`_validate_path_component_score()` is defined at `src/attack_path_analyzer/risk_scoring/scoring.py:1735-1786`. Scenario selection in `score_attack_path()` now sets `diagnostic_only = True` unconditionally at `scoring.py:1859-1862`. The resolver does not require Scenario components for a diagnostic path (`scoring.py:1912`), and numeric bottleneck construction is guarded by `if not diagnostic_only` at `scoring.py:1990`.

The diagnostic `_build_score()` path clears technical bounds and sets non-rejected diagnostic status/band to unavailable. Because no components are appended for Scenario, `component_score_ids` remains empty (`scoring.py:2102` and the surrounding call).

### Independent reproduction

Using the existing valid path fixtures, I supplied exact `RiskView.SCENARIO` scores for every representative hop, each with complete dimensions and positive technical bounds. I also supplied a path business impact. The following arrangements were executed:

1. Exact Scenario scores in a Mapping keyed by `(transition_id, target_asset_id, "scenario")`.
2. The same exact Scenario scores as an Iterable.
3. Exact Scenario scores plus an additional valid non-Scenario score.

Observed for all three:

```text
score_view=scenario
technical_score_min=None
business_score_min=None
component_score_ids=()
technical_score_status=unavailable
prioritize_risks(view=SCENARIO)=()
scenario_maximum=None
score_id in scenario_maxima[0].excluded_score_ids=True
```

This independently reproduces the original attack input but confirms the correction. `aggregation.py:84-91` still treats bounded Scenario records as maxima candidates in the generic implementation, but the corrected path flow cannot produce bounded Scenario records. No alternative supplied-score arrangement tested could make a Scenario path numerically rankable.

## 5. Component identity validation

### Source review

`_validate_path_component_score()` now checks:

- `RiskScore` instance and `subject_type == "transition"` (`scoring.py:1743-1745`)
- matching `assessment_id` with `CrossAssessmentScoreError` (`scoring.py:1747-1751`)
- `endpoint_role == "target"` (`scoring.py:1753-1757`)
- incompatible non-`None` `projection_granularity` (`scoring.py:1759-1763`)
- for Mapping keys, exact equality of key transition ID, context asset ID, and view with the score’s own fields (`scoring.py:1765-1786`)

The helper is called for every Mapping entry (`scoring.py:1812-1817`), every Iterable entry (`scoring.py:1819-1826`), and every resolved component (`scoring.py:1963-1967`). A valid Mapping and valid Iterable produce the same score identity in the new regression test.

### Independently verified cases

The new `PathViewRevision7Tests.test_path_component_validation_rejects_mismatched_metadata_mapping_and_iterable` was executed as part of the 18-test class and covers:

- wrong assessment ID in Mapping and Iterable forms;
- wrong subject ID under a matching Mapping key;
- wrong context asset ID under a matching Mapping key;
- wrong endpoint role in Mapping and Iterable forms;
- wrong projection granularity in Mapping and Iterable forms;
- wrong score view under a matching Mapping key;
- valid Mapping and Iterable inputs.

Source review additionally confirms wrong `subject_type` raises `InconsistentEndpointMappingError`, and a malformed/inconsistent Mapping key is rejected by the exact key comparisons. An Iterable score for another transition cannot satisfy the actual path lookup and fails with a missing required component unless a valid component is also supplied; unrelated valid transition scores may remain in a broader Iterable collection without being used.

The correction is fail-closed for the requested component identity contract. The specification explicitly allows a `None` component granularity when the projection granularity is non-`None` (`M13_PATH_VIEW_SPECIFICATION_REVISION.md:170-176`); this was not treated as a defect.

## 6. Documentation consistency

### Corrected consistently

- `M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:3-7` marks Revision 7 approved and preserves Revision 6 history.
- `M13_PATH_VIEW_SPECIFICATION_REVISION.md:3-4` now marks the normative specification approved and identifies Revision 6 as historical baseline.
- The Scenario matrix rule is unconditionally diagnostic-only in the plan (`M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:318`) and specification (`M13_PATH_VIEW_SPECIFICATION_REVISION.md:124`).
- Reports and README use current counts of 106 M13 tests and 1,231 full-suite tests, with older 88/1,213 counts explicitly presented as historical Revision 6 data.
- Current reports consistently state `m13-v2` for new defaults and preserve the M14 grouping contract.

### Remaining inconsistencies

1. `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:1989-1990` says: “A scenario score is numerically retained but never enters accepted or potential maxima.” This conflicts with the approved Revision 7 path contract at line 318, which says Scenario components are never numerically aggregated and Scenario path records have `None..None` bounds. Even if the older sentence refers to a lower-level score rather than a path score, it is not qualified as historical and is materially ambiguous in the M13 plan.
2. `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md:346` still says “Proposed test targets; no tests have been implemented or run.” This is false for the current Revision 7 working tree, where 18 `PathViewRevision7Tests` and the complete 1,231-test suite have been executed. It also conflicts with the approved status and the correction/final verification reports.
3. `docs/M13_IMPLEMENTATION_REPORT.md:78,90-119` retains its Revision 6-era 88/1,213 description before a later Revision 7 addendum. The historical labeling is sufficient to avoid treating it as a current count, but the section heading “Final Verification Summary” remains potentially misleading.

These are documentation/source-of-truth defects, not observed executable scoring defects. They block an unconditional approval under the audit instruction because no blocking inconsistency may remain.

## 7. Regression and compatibility verification

The two new tests genuinely exercise the corrected defects:

- `tests/test_m13_risk_scoring.py:3552-3624` supplies complete Scenario component scores for every hop, checks no bounds/status contribution/component IDs, checks prioritization exclusion, and checks assessment maxima exclusion.
- `tests/test_m13_risk_scoring.py:3626-3703` checks valid Mapping/Iterable equivalence and metadata mismatch failures.

The existing 16 Revision 7 path tests remain present; the class now contains 18 tests. No `score_transition()` contract was changed. Serialization and reporting compatibility smoke tests passed.

The current worktree still contains the pre-existing tracked modifications in `README.md`, `docs/algorithms.md`, `src/attack_path_analyzer/__init__.py`, `src/attack_path_analyzer/graph_projection.py`, and `src/attack_path_analyzer/traversal.py`, plus the previously existing untracked M10–M13 work. The first audit recorded the same baseline modifications. No new M8–M12 source or test modification was introduced by this audit, and the full suite passed.

## 8. Test and verification results

All commands used `.venv\Scripts\python.exe` (Python 3.14.3).

| Command | Result | Exit |
|---|---:|---:|
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_m13_risk_scoring` | 106 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_m13_risk_scoring.PathViewRevision7Tests` | 18 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest discover -s tests -p 'test_*.py'` | 1,231 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `.venv\Scripts\python.exe -m compileall -q main.py src tests` | Clean | 0 |
| `git diff --check` | Clean; existing LF/CRLF warning only | 0 |
| `.venv\Scripts\python.exe main.py --help` | Help displayed | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_reporting tests.test_m13_risk_scoring.SerializationRoundTripTests` | 93 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_security_serialization` | 3 passed, 0 failures, 0 errors, 0 skipped | 0 |

The reporting/serialization total is 92 when `test_reporting` (89) and `test_security_serialization` (3) are combined, matching the correction report. The combined command above also included four M13 serialization round-trip tests, for 93 executed tests.

## 9. Newly discovered defects

### MEDIUM — Residual Scenario wording in the approved architecture plan

Location: `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:1989-1990`.

The statement that a Scenario score is numerically retained conflicts with the unconditional diagnostic-only rule at line 318 and with the corrected implementation. It can mislead a future maintainer into reintroducing the original numeric Scenario behavior.

### LOW — Normative test matrix still claims no tests were implemented or run

Location: `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md:346`.

The statement is stale and conflicts with the current 106/1,231 verification evidence. It weakens the reliability of the normative specification and correction audit trail.

### LOW — New adversarial test coverage is not exhaustive

The added regression test does not separately execute a wrong `subject_type` case or a valid-score/incorrect-key case. Both are rejected by the reviewed helper, and the broader Mapping/Iterable cases pass, so this is not an executable blocking defect. Adding those two assertions would make the required identity matrix explicit.

## 10. Final recommendation

The corrected implementation is behaviorally sound for the two original critical/high defects, and all required verification commands passed. M13 should nevertheless remain **NOT APPROVED** until the residual contradictory/stale documentation is corrected or explicitly marked historical, especially the Scenario sentence in the approved plan and the “no tests implemented or run” statement in the normative specification. After that documentation cleanup and, preferably, the two small test-coverage additions, a final approval audit can be issued without another scoring implementation cycle.
