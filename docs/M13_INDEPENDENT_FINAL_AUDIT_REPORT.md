# M13 Independent Final Audit Report

Audit date: 2026-11-28

## A. Executive verdict

**NOT APPROVED — CORRECTIONS REQUIRED**

The implementation passes the claimed automated counts and the ordinary Revision 7 regression cases, but it does not satisfy the required Approach B contract in all inputs. In particular, exact `SCENARIO` component records can be numerically aggregated, and the path component index does not validate the identity and assessment contract of supplied scores. Both defects are independently reproducible and affect fail-closed behavior or downstream risk isolation.

## B. Repository state

Initial state was recorded before this audit:

- Branch: `main` (`main...origin/main`)
- Existing tracked modifications: `README.md`, `docs/algorithms.md`, `src/attack_path_analyzer/__init__.py`, `src/attack_path_analyzer/graph_projection.py`, `src/attack_path_analyzer/traversal.py`.
- Existing untracked files/directories: `M13_ARCHITECTURE_IMPLEMENTATION_DISCREPANCY_REPORT.md`, `backups/`, the M10–M13 documents under `docs/`, the `attack_transitions/`, `host_assessment/`, `risk_scoring/`, and `vulnerability/` source directories, the listed M10–M13 fixtures, and the listed M10–M13 test files.
- No reset, clean, revert, stash, branch switch, commit, push, or history-changing Git operation was performed.
- The plan is Revision 7 and explicitly preserves Revision 6 history (`docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:3-7, 2488-2501`).
- New default paths use `m13-v2` in `score_attack_path()` and `build_assessment_risk_summary()` (`scoring.py:1745-1746`, `aggregation.py:142`). No source or test reference to `m13-v1` was found; historical documentation references are explicitly labeled as Revision 6/versioning history.

Files inspected included the two M13 specifications, the five requested risk-scoring implementation files, `tests/test_m13_risk_scoring.py`, the three M13 reports, `README.md`, and the necessary `resolver.py` and attack-transition path aggregate code. No existing source, test, plan, report, or README file was modified. This report is the only file created by the audit.

## C. Specification compliance

| Requirement | Source location | Test/evidence | Result |
|---|---|---|---|
| Revision 7 plan and Revision 6 history are present | `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:3-7, 2488-2501` | Read directly | PASS |
| Representative-state precedence is used | `src/attack_path_analyzer/risk_scoring/scoring.py:1774-1810` | 16 Revision 7 tests; targeted source review | PASS |
| All-blocked paths are numeric `BLOCKED` | `scoring.py:1800-1802, 1845-1847` | `test_path_all_blocked_composes_zero_numeric_blocked` | PASS |
| All-incomplete paths are numeric `POTENTIAL_INCOMPLETE` | `scoring.py:1806-1808, 1849-1856` | `test_path_all_incomplete_evaluation_composes_potential_incomplete` | PASS |
| All-satisfied paths emit one `POTENTIAL_UNVERIFIED` record, with incomplete dimensions represented in-place | `scoring.py:1810-1811, 1954-1967` | `test_path_satisfied_incomplete_dims_single_pu_record` | PASS |
| Scenario paths are always diagnostic-only under the required Approach B rule | `scoring.py:1798-1799, 1821-1826, 1860-1861` | Adversarial exact-scenario-components check returned numeric `SCENARIO` `56.25..56.25` | **FAIL** |
| Mixed blocked and mixed incomplete paths are diagnostic-only | `scoring.py:1800-1808, 1845-1856` | Corresponding two Revision 7 tests | PASS |
| Rejected representative paths are diagnostic-only and ineligible | `scoring.py:1794-1797, scoring.py:592-603, 1996-1999` | Rejected multi-hop and rejected-precedence tests | PASS |
| Rejected alternatives do not alter primary view or numeric result and are retained | `scoring.py:2004-2009, 2036`; canonical path digest in `canonical.py:47-58` | `test_rejected_alternative_mutation_changes_score_id_only` | PASS |
| Required component records are identity-, endpoint-, assessment-, and view-bound | `scoring.py:1758-1769, 1871-1912` | Iterable index duplicate/conflict tests pass; mapping adversarial check accepted wrong subject/assessment | **FAIL** |
| Diagnostic-only records cannot be ranked as positive risk | `aggregation.py:54-91, 389-426` | Ordinary diagnostic tests pass; exact scenario numeric record was rankable by bounds | **FAIL** |
| Per-view maxima and duplicate `(path_id, view)` detection are isolated | `aggregation.py:246-259` | `test_path_downstream_isolation_ordering_and_no_double_count` | PASS, subject to failed scenario/mapping cases |
| Content-bound identity includes alternatives and deterministic canonical values | `scoring.py:520-524, 595-617`; `canonical.py:28-65` | Alternative mutation and serialization tests | PASS |
| Fail-closed empty, duplicate, conflicting, missing, and invalid-support cases | `scoring.py:1758-1769, 1832-1840, 1896-1912` | Missing-component, invalid-support, and index tests | PASS for covered cases |
| Normative specification status is consistent with the approved Revision 7 plan | `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md:3-4` vs. plan `:3-7` | Direct document comparison | **FAIL** |

## D. Path-view verification

The implementation classifies representative transitions before component resolution and uses the requested precedence. The resulting case matrix is:

| Representative states | Required result | Observed result |
|---|---|---|
| All `NOT_EVALUATED` | One diagnostic `STRUCTURAL` record, no bounds | PASS |
| At least one `MODELED`, all satisfied | One diagnostic `SCENARIO` record, no bounds | PASS for ordinary `score_transition()` output; FAIL when exact scenario components are supplied because source changes `diagnostic_only` to `False` |
| At least one `MODELED`, plus blocked/incomplete | Diagnostic `SCENARIO`, secondary tags retained | PASS |
| All blocked | Numeric `BLOCKED`, exact `0.0..0.0` | PASS |
| Blocked plus satisfied | Diagnostic `BLOCKED`, blocked components only | PASS |
| Blocked plus incomplete | Diagnostic `BLOCKED`, blocked components only | PASS |
| All incomplete evaluation, including `NOT_EVALUATED` | Numeric `POTENTIAL_INCOMPLETE` | PASS |
| Satisfied plus incomplete/`NOT_EVALUATED` | Diagnostic `POTENTIAL_INCOMPLETE` | PASS |
| Any rejected representative | Diagnostic `REJECTED`, `INELIGIBLE`, no bounds | PASS |
| All satisfied with incomplete/bounded dimensions | One `POTENTIAL_UNVERIFIED` record; no duplicate incomplete record | PASS |

The scenario defect is at `scoring.py:1799` and `1821-1826`: the code starts with `diagnostic_only = False`, then keeps it false if every hop has a supplied `SCENARIO` score. The subsequent `scoring.py:1929-1980` path aggregates those component dimensions. This violates the audit requirement that Scenario paths are diagnostic-only and that only all-blocked, all-incomplete, and all-satisfied numeric cases may aggregate.

Independent reproduction used the existing `PathViewRevision7Tests` fixtures, replaced the two transition component views with exact `RiskView.SCENARIO` records, and called `score_attack_path()` with both exact keys. Observed output:

```text
scenario 56.25 56.25 complete complete ('scenario-1', 'scenario-2')
```

## E. Risk contribution and downstream verification

Rejected paths produced by the normal path flow have no bounds, `INELIGIBLE` technical status/band, `numeric_result_kind="ineligible"`, and are placed in rejected diagnostic maxima. `prioritize_risks()` skips records with `None` bounds, so the ordinary rejected and diagnostic cases do not contribute positive risk.

The isolation is not complete for the adversarial scenario case. `_compute_maxima_for_bucket()` treats any bounded `SCENARIO` record as eligible (`aggregation.py:84-91`), and `prioritize_risks()` only filters by view, contribution view, and non-`None` bounds (`aggregation.py:399-406`). Therefore the numeric scenario record reproduced above can enter `scenario` maxima and be returned by `prioritize_risks(view=RiskView.SCENARIO)`. It is not accepted-risk presence, but it is still an impermissible numeric diagnostic path and violates the requested downstream isolation rule.

`build_assessment_risk_summary()` rejects duplicate `(path_id, score_view)` records (`aggregation.py:246-259`) and keeps view maxima separate. It does not itself group records across views by `(assessment_id, path_id)`; the M14 contract is documented as a consumer obligation. That contract is present in the plan/specification and reports, but there is no M14 implementation in scope to verify.

## F. Identity and provenance verification

- Default calculation version is `m13-v2`; explicit historical/custom policies can still carry their caller-supplied version, as permitted by the policy API.
- `source_content_digest(path)` canonicalizes the frozen dataclass recursively, including `PathHop.alternative_transitions`; the rejected-alternative test confirmed that changing an alternative changes `score_id` without changing view or numeric bounds.
- Representative transition IDs are retained in `route_transition_ids`; rejected alternative IDs are retained in `rejected_route_ids` (`scoring.py:2004-2009, 2036`).
- `component_score_ids` and `component_score_views` include only components actually appended to `components`; diagnostic structural/scenario records from normal transition output have empty component lists.
- `_build_score()` binds policy digest, `as_of`, dimensions, support partitions, component IDs/views, route IDs, and source content digests into the stable identity (`scoring.py:466-524`).
- Canonical handling of `None`, missing markers, enums, finite floats, mappings, sets, dataclasses, sequences, and UTC timestamps was exercised by the serialization tests and the four-test serialization smoke run.

Important identity/provenance defect: the `transition_scores` mapping branch merely copies the mapping (`scoring.py:1758-1761`). The iterable branch checks only `subject_type` (`scoring.py:1762-1769`). Neither branch validates that the matched score's `assessment_id`, `subject_id`, `context_asset_id`, `endpoint_role`, projection granularity, and `score_view` agree with the path key and projection. An independent check supplied a score keyed for the correct hop but with `subject_id="wrong-transition"` and `assessment_id="other-assessment"`; `score_attack_path()` returned a successful `POTENTIAL_UNVERIFIED` path score and included that score as a component.

## G. Test verification

All commands below used the repository’s `.venv\Scripts\python.exe` (Python 3.14.3).

| Command | Result | Exit code |
|---|---:|---:|
| `.venv\Scripts\python.exe -m unittest tests.test_m13_risk_scoring` without `PYTHONPATH` | Import error: `No module named 'attack_path_analyzer'` | 1 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_m13_risk_scoring` | 104 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest discover -s tests -p 'test_*.py'` | 1,229 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_m13_risk_scoring.PathViewRevision7Tests` | 16 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_reporting` | 89 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `PYTHONPATH=src .venv\Scripts\python.exe -m unittest tests.test_m13_risk_scoring.SerializationRoundTripTests` | 4 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `.venv\Scripts\python.exe -m compileall -q main.py src tests` | Clean | 0 |
| `git diff --check` | Clean; Git emitted only an LF/CRLF warning for an existing modified file | 0 |
| `.venv\Scripts\python.exe main.py --help` | Help displayed | 0 |

The missing `PYTHONPATH` failure is an environment/import configuration issue rather than a source syntax defect: the project has no packaging configuration and the venv does not have `src` installed. The source-path-corrected documented-style commands pass.

The 16 `PathViewRevision7Tests` do exercise all listed ordinary state combinations, rejection precedence, incomplete dimensions, missing/invalid components, index errors, rejected-alternative identity, and downstream isolation. They do not test exact supplied `SCENARIO` components, invalid assessment/endpoint metadata in a component mapping, or multiple different-view records for one logical path.

## H. Documentation consistency

1. `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` declares Revision 7 approved, while `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md:3-4` still says “Proposed specification,” uses Revision 6 as its baseline, and says Revision 7 is not assumed approved. The later sections and reports claim owner approval. This is a source-of-truth inconsistency.
2. The plan table at `docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:318` says exact all-hop `SCENARIO` components may permit numeric aggregation, while the audit’s required Approach B rule explicitly requires Scenario paths to be diagnostic-only. The source follows the former wording, not the stricter audit requirement.
3. Historical 88/1,213 counts remain in the implementation and final verification reports, but they are explicitly labeled Revision 6 history and are superseded by the current 104/1,229 addenda. README current counts are consistent at 104 and 1,229.
4. The reports claim all Revision 7 acceptance criteria are satisfied, but the targeted scenario and component-index checks above disprove that claim.

## I. Findings

### CRITICAL-1 — Numeric Scenario aggregation violates the required Approach B contract

Evidence: `src/attack_path_analyzer/risk_scoring/scoring.py:1798-1799, 1821-1826, 1929-1980` sets `diagnostic_only=False` when every exact Scenario component is present and calculates numeric bottleneck dimensions. The independent reproduction returned `scenario 56.25 56.25 complete complete`.

Impact: A Scenario path, which must be diagnostic-only under the audit requirement, can produce numerical bounds and become eligible for Scenario maxima/prioritization. This is a direct path-view and downstream risk-isolation violation.

### HIGH-2 — Path component scores are not validated against their lookup contract

Evidence: `score_attack_path()` copies mapping inputs without validation (`scoring.py:1758-1761`) and the iterable index validates only `subject_type` (`scoring.py:1762-1769`). It does not reject mismatched assessment, subject, endpoint role, context asset, granularity, or matched view metadata. An adversarial score with the wrong subject and assessment was accepted and used.

Impact: A caller can inject a score from another transition or assessment into a path by supplying a matching external key. This breaks fail-closed mapping, provenance correctness, and deterministic score identity semantics.

### MEDIUM-3 — Normative specification approval/status is internally inconsistent

Evidence: The plan declares Revision 7 approved (`M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md:3-7`), while the path-view specification still declares itself proposed and says Revision 7 is not assumed approved (`M13_PATH_VIEW_SPECIFICATION_REVISION.md:3-4`).

Impact: Reviewers and downstream implementers do not have one unambiguous approval status. The discrepancy also coincides with the Scenario numeric rule conflict.

### LOW-4 — Revision 7 regression coverage omits the two failing input classes

Evidence: `PathViewRevision7Tests` contains all 16 listed tests (`tests/test_m13_risk_scoring.py:3119-3529`) and passes, but no test supplies all-hop exact Scenario components and no test asserts rejection of a mismatched component score in either mapping or iterable form.

Impact: The passing suite gives false confidence for two critical boundary conditions. Add focused tests for Scenario always-diagnostic behavior and component metadata validation after correcting the implementation.

## J. Final closure recommendation

M13 must not be formally closed in the current state. Corrections are mandatory for the Scenario numeric path, downstream Scenario isolation, and component-score contract validation. The repository is not ready to proceed to M14 until those corrections are implemented, the contradictory specification status/rule is reconciled, and the targeted regression tests pass alongside the existing 104-test M13 and 1,229-test full suites.
