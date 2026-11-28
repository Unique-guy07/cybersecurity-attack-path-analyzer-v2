# M13 Correction and Completion Report

## Verdict

`M13 CORRECTIONS COMPLETE — ALL ACCEPTANCE CRITERIA SATISFIED`

## Scope and baseline

This report continues the existing M13 implementation and preserves the
pre-existing M8–M12 working-tree changes. The initial baseline was 1,211 tests:
1,202 passed, 0 failures, 9 errors, 0 skipped, exit code 1. The nine errors
were all invalid fixtures in the newly added `CorrectionRegressionTests`.

## Sonnet work retained and corrected

Retained: strict boolean validation in `coverage.py` (Plan §§7.2–7.3), the
`score_finding()` valid-unverified-route restriction (Plan §§3.3–3.3.1),
rejected-finding support quarantine, and source-content digest participation in
score identity.

Corrected/completed:

- Repaired all nine invalid fixtures: missing evidence IDs, unsupported
  `Finding.record_id`, unsupported `GraphProjection` constructor arguments,
  self-loop transitions, and unsupported `AttackTransition` fields.
- Completed rejected transition lifecycle isolation. Rejected-only linked
  findings produce a rejected diagnostic; rejected findings neither promote
  risk nor veto an independent valid linked finding.
- Expanded score identity with source IDs, endpoint mapping context, support
  partitions, dimensions/provenance, component mappings, fallback metadata,
  and business-impact identity.
- Expanded asset and assessment summary identities with asset/policy/as-of,
  coverage, score, asset-summary, observation, and impact dependencies.
- Implemented service-specific exposure attribution, freshness-window
  precedence, stale/unknown handling, and conflict-policy selection.
- Deeply normalized all `RiskScoringPolicy` mappings to recursive immutable
  `FrozenDict` values at construction.
- Restored the `MISSING` canonical marker during deserialization, including
  nested mappings and malformed-marker rejection.
- Narrowed resolver fallback exception handling to expected lookup misses;
  structural mapping errors now propagate.

## Files modified

`src/attack_path_analyzer/risk_scoring/models.py`,
`scoring.py`, `serialization.py`, `aggregation.py`, `resolver.py`,
`tests/test_m13_risk_scoring.py`, and the three M13 reports.

No M8–M12 source file was changed by this correction pass.

## Regression coverage

The repaired methods are:

`test_CF01_string_true_rejected_as_completion_proof`,
`test_CF02_string_false_rejected_as_completion_proof`,
`test_CF03_integer_one_rejected_as_completion_proof`,
`test_CF04_integer_zero_rejected_as_completion_proof`,
`test_CF05_none_rejected_as_completion_proof`,
`test_CF06_nonempty_dict_rejected_as_completion_proof`,
`test_CF07_coverage_evaluation_dataclass_rejects_nonbool`,
`test_CF08_bool_true_accepted_as_completion_proof`,
`test_CF09_bool_false_accepted_as_completion_proof`,
`test_CD01_valid_verified_plus_invalid_unverified_no_potential_unverified`,
`test_CD02_valid_verified_plus_incomplete_no_potential_unverified`,
`test_CD03_valid_unverified_route_alone_emits_potential_unverified`,
`test_CE01_rejected_finding_invalid_support_quarantined_from_transition`,
`test_CE02_non_rejected_finding_invalid_support_still_contaminates`,
`test_CB01_finding_mutation_changes_score_id`,
`test_CB02_asset_mutation_changes_score_id`,
`test_CB03_policy_mutation_changes_score_id`, and
`test_CB04_identical_inputs_produce_identical_score_id`.

Additional tests are
`M13FoundationTests.test_policy_mappings_are_deeply_immutable` and
`SerializationRoundTripTests.test_missing_sentinel_round_trips_and_malformed_marker_fails`.
Existing F01–F23, P01–P15, H01–H09, N01–N15, C01–C12, and S01–S08 coverage
was preserved.

## Verification results

| Command | Result | Exit |
|---|---:|---:|
| M13 unittest suite | 88 passed, 0 failures, 0 errors, 0 skipped | 0 |
| Full unittest discovery | 1,213 passed, 0 failures, 0 errors, 0 skipped | 0 |
| `python -m compileall -q main.py src tests` | clean | 0 |
| `git diff --check` | clean | 0 |
| `python main.py --help` | CLI help displayed | 0 |

The final count is two higher than the 1,211-test baseline because two direct
correction tests were added. The repaired 18 tests were already in the
baseline and changed from errors to passing tests.

## Compatibility and limitations

M8–M12 public contracts remain compatible; the full integration suite passed
without changing their source files. The M12 boundary remains authoritative:
`TraceableAttackPath.path_verified` is not promoted, so accepted path risk is
not fabricated. Evidence remains provenance/integrity input and never
contributes confidence. Missing collector completion proof remains
conservative coverage incompleteness.

No Git stage, commit, branch, reset, clean, merge, rebase, or push operation
was run.

## Revision 7 Path-View Correction Addendum (`m13-v2`)

Following owner approval of `docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md` and
`docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md` (Revision 7), the path-view
scoring pass added:

- Representative-state precedence (`REJECTED > SCENARIO > BLOCKED > STRUCTURAL >
  POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED`) in `score_attack_path()`.
- Single `POTENTIAL_UNVERIFIED` emission for all-satisfied paths with
  incomplete/bounded dimensions (`incomplete_dimensions` flag, `INCOMPLETE`/
  `BOUNDED` status).
- Diagnostic-only path records for `STRUCTURAL`, `SCENARIO`, mixed `BLOCKED`,
  mixed `POTENTIAL_INCOMPLETE`, and `REJECTED` (`INELIGIBLE` status/band for
  `REJECTED`; `UNAVAILABLE` for non-rejected diagnostic-only views), with
  per-hop `path_state:...` tags in `uncertainty_flags` and explicit
  `rejected_route_ids`.
- Default `calculation_version` advanced to `m13-v2` in `score_attack_path()`
  and `build_assessment_risk_summary()`, with M14 logical-path grouping by
  `(assessment_id, path_id)`.
- 20 regression tests in `PathViewRevision7Tests` (`tests/test_m13_risk_scoring.py`),
  including `SCENARIO` always-diagnostic-only and component-score identity
  validation tests (`subject_type` and malformed/mismatched `Mapping` keys),
  bringing the M13 suite from 88 (Revision 6 baseline) to 108 tests and the
  full suite from 1,213 to 1,233 passing tests. See
  `docs/M13_FINAL_AUDIT_CORRECTION_REPORT.md` and
  `docs/M13_FINAL_DOCUMENTATION_CORRECTION_REPORT.md`.
