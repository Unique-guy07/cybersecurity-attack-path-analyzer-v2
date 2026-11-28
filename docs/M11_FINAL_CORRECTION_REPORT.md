# M11 Final Correction Report — SEC-HIGH-01: Recursive CPE Resolution & SEC-LOW-01 Cleanups

**Document:** `docs/M11_FINAL_CORRECTION_REPORT.md`\
**Milestone:** M11 (Vulnerability Intelligence & Contextual Correlation Pipeline)\
**Date:** November 10, 2026\
**Platform:** Windows 11 AMD64 | Python 3.14.3\
**Repository:** `D:\VIT SYLLABUS\SY\Sem 3\DM\cybersecurity-attack-path-analyzer-v2`\
**Reference Architecture:** `docs/M11_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md`\
**Audit Report Reference:** `docs/M11_COMPREHENSIVE_AUDIT_REPORT.md`\
**Verification Status:** APPROVED (1,024/1,024 tests passing, exit code 0)

---

## 1. Executive Summary

During the comprehensive audit of the M11 vulnerability subsystem (reported in `docs/M11_COMPREHENSIVE_AUDIT_REPORT.md`), a high-severity correlation defect was discovered:

- **SEC-HIGH-01 (High):** `correlator.py:correlate_targets()` did not recursively inspect `node.children` when extracting matching CPE criteria. When NVD advisories used nested configuration trees (such as an outer `AND` node combining a vulnerable application `OR` child and an environmental operating system `OR` child), the configuration tree was correctly evaluated as `APPLICABLE`, but `matched_cpe` remained `None` because the top-level node had an empty `cpe_matches` tuple. As a consequence, valid applicable vulnerabilities were discarded.
- **SEC-LOW-01 (Low):** `engine.py:_resolve_bundle()` contained dead code after a `return` statement and lacked explicit `FileNotFoundError` validation for missing file paths.

Both issues have been resolved, comprehensively tested, and verified against the full repository test suite.

---

## 2. Root Cause of SEC-HIGH-01

### 2.1 The Problem

NVD JSON 2.0 advisories frequently express compound applicability using nested operator configurations. A canonical pattern (such as CVE-2020-15778 or CVE-2023-38408) is structured as:

```text
Root Node: Operator = AND (negate=False, cpe_matches=())
├── Child Node 1: Operator = OR (negate=False)
│   └── cpe_match: criteria = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", vulnerable = True, versionEndIncluding = "8.4p1"
└── Child Node 2: Operator = OR (negate=False)
    └── cpe_match: criteria = "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*", vulnerable = False
```

In this schema:
1. The root node has `operator = "AND"`, `children = (Child1, Child2)`, and **`cpe_matches = ()`**.
2. Child 1 represents the vulnerable application (`vulnerable = True`).
3. Child 2 represents the environmental operating system requirement (`vulnerable = False`).

### 2.2 Where the Original Implementation Failed

In `src/attack_path_analyzer/vulnerability/correlator.py`, the configuration evaluation logic correctly evaluated the nested tree recursively via `evaluate_nvd_configurations(...)`, returning `ConfigurationEvaluationResult.APPLICABLE`.

However, the extraction of the matching CPE criterion was implemented as a shallow loop over top-level nodes:

```python
# PREVIOUS FLAWED IMPLEMENTATION (lines 996-1036)
matched_cpe = None
for node in advisory.configurations:
    for crit in node.cpe_matches:  # <-- FLAW: Root node cpe_matches is empty!
        if crit.vulnerable and target.cpe.matches(crit.criteria):
            # ...
            matched_cpe = crit
```

Because `node.cpe_matches` is empty on the root `AND` node, `matched_cpe` was never assigned and remained `None`.

The subsequent guard clause then discarded the match:

```python
if matched_cpe is None:
    continue
```

As a result, any vulnerability conditioned on operating system or environmental dependencies was silently dropped.

---

## 3. Exact Implementation Changes

### 3.1 Changes in `src/attack_path_analyzer/vulnerability/correlator.py`

#### A. Helper Data Structures and Version Evaluation
Added ranking dictionary `_VERSION_RESULT_RANK` and helper `_evaluate_target_version` to provide deterministic preference ordering for version comparison results:

```python
_VERSION_RESULT_RANK = {
    VersionComparisonResult.EXACT_MATCH: 1,
    VersionComparisonResult.IN_RANGE: 2,
    VersionComparisonResult.INDETERMINATE_BACKPORT: 3,
    VersionComparisonResult.INDETERMINATE: 4,
    VersionComparisonResult.OUT_OF_RANGE: 5,
}

def _evaluate_target_version(
    criterion: NvdCpeMatch, target: TargetSoftware
) -> VersionComparisonResult:
    if target.version:
        return evaluate_version_boundary(
            target_version=target.version,
            version_start_including=criterion.version_start_including,
            version_start_excluding=criterion.version_start_excluding,
            version_end_including=criterion.version_end_including,
            version_end_excluding=criterion.version_end_excluding,
            exact_version=criterion.cpe23_uri.split(":")[5]
            if len(criterion.cpe23_uri.split(":")) > 5
            and criterion.cpe23_uri.split(":")[5] not in ("*", "-")
            else None,
        )
    return VersionComparisonResult.INDETERMINATE
```

#### B. Recursive Match Finder
Added `_find_vulnerable_matches` and `_find_vulnerable_match`:

```python
def _find_vulnerable_matches(
    node: NvdConfigurationNode,
    target: TargetSoftware,
) -> list[tuple[NvdCpeMatch, VersionComparisonResult]]:
    """Recursively find all vulnerable CPE criteria matching target within a configuration tree.

    Inspects node.cpe_matches for criteria with vulnerable=True that match the
    target's CPE, and recursively traverses node.children.
    """
    matches: list[tuple[NvdCpeMatch, VersionComparisonResult]] = []

    for crit in node.cpe_matches:
        if not crit.vulnerable:
            continue
        if target.cpe.matches(crit.criteria):
            v_res = _evaluate_target_version(crit, target)
            matches.append((crit, v_res))

    for child in node.children:
        matches.extend(_find_vulnerable_matches(child, target))

    return matches


def _find_vulnerable_match(
    node_or_configurations: NvdConfigurationNode | Sequence[NvdConfigurationNode],
    target: TargetSoftware,
) -> tuple[NvdCpeMatch | None, VersionComparisonResult]:
    """Find the best vulnerable CPE match across a configuration tree or sequence of nodes.

    Deterministic tie-breaking:
    1. Lowest rank in _VERSION_RESULT_RANK (EXACT_MATCH > IN_RANGE > INDETERMINATE_BACKPORT > INDETERMINATE > OUT_OF_RANGE)
    2. criteria string (lexicographic)
    3. cpe23_uri string (lexicographic)
    """
    if isinstance(node_or_configurations, NvdConfigurationNode):
        nodes = [node_or_configurations]
    else:
        nodes = list(node_or_configurations)

    all_matches: list[tuple[NvdCpeMatch, VersionComparisonResult]] = []
    for node in nodes:
        all_matches.extend(_find_vulnerable_matches(node, target))

    if not all_matches:
        return None, VersionComparisonResult.OUT_OF_RANGE

    all_matches.sort(
        key=lambda item: (
            _VERSION_RESULT_RANK.get(item[1], 99),
            item[0].criteria,
            item[0].cpe23_uri,
        )
    )
    return all_matches[0]
```

#### C. Replacement in `correlate_targets()`
Replaced lines 996–1036 with a direct invocation:

```python
matched_cpe, v_res = _find_vulnerable_match(advisory.configurations, target)
```

Exported `_find_vulnerable_match` in `__all__` for public module consumption and unit testing.

---

### 3.2 Changes in `src/attack_path_analyzer/vulnerability/engine.py`

#### A. Dead Code Elimination (SEC-LOW-01)
In `_resolve_bundle()`, removed dead unreachable code that followed a `return` statement:

```python
# BEFORE:
return SecurityAssessmentBundle.from_dict(parsed)
raise ValueError(f"Cannot resolve bundle from input type: {type(bundle_or_input)}")

# AFTER:
return SecurityAssessmentBundle.from_dict(parsed)
```

#### B. Explicit Path Validation
Added explicit check to raise `FileNotFoundError` when a non-JSON string does not correspond to an existing file:

```python
if isinstance(bundle_or_input, str):
    stripped = bundle_or_input.strip()
    if not stripped.startswith("{") and not os.path.isfile(bundle_or_input):
        raise FileNotFoundError(f"File not found: {bundle_or_input!r}")
```

---

## 4. Distinction Between Vulnerable and Environmental Criteria

NVD configuration nodes carry a boolean flag `crit.vulnerable` on each `NvdCpeMatch`:

| Criterion Role | `vulnerable` Flag | Purpose in Evaluation | Selection as `matched_cpe` |
|---|---|---|---|
| **Vulnerable Product** | `True` | Identifies the software component containing the vulnerability (e.g., OpenSSH). | **Eligible** (if target CPE matches). |
| **Environmental Platform** | `False` | Identifies required prerequisite runtime conditions (e.g., running on Linux kernel or Ubuntu OS). | **Never Eligible** (`not crit.vulnerable` check skips candidate collection). |

### Enforcement Guarantee
In `_find_vulnerable_matches()`:
```python
if not crit.vulnerable:
    continue
```
This guarantees that even if a host matches the operating system platform criterion (e.g., `cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*`), that criterion will never be erroneously recorded as the software vulnerability itself. The finding will always point to the actual vulnerable software target.

---

## 5. Regression Test Coverage

A total of **16 new regression tests** were authored across two test modules:

### 5.1 Correlator Regression Tests (`tests/test_vulnerability_correlator.py`)

Added test class `TestRecursiveCpeResolution` with 14 comprehensive tests:

1. `test_flat_single_node_configuration_regression`: Verifies backward compatibility with flat single-node configurations.
2. `test_nested_and_with_or_children`: Verifies outer AND with inner OR vulnerable child.
3. `test_nested_and_with_vulnerable_and_environmental_children`: Verifies outer AND with vulnerable app child and environmental OS child.
4. `test_multiple_nested_levels_depth_3`: Verifies deep configuration trees of depth $\ge 3$.
5. `test_vulnerable_in_second_child`: Verifies that matches in non-first children are discovered.
6. `test_multiple_vulnerable_criteria_deterministic_selection`: Verifies that when multiple criteria match, in-range matches are prioritized over out-of-range matches deterministically.
7. `test_environmental_criteria_never_selected`: Verifies environmental criteria (`vulnerable=False`) are never selected as `matched_cpe`.
8. `test_nested_configuration_version_out_of_range`: Verifies that a version out of range produces `OUT_OF_RANGE` and does not match as applicable.
9. `test_nested_configuration_missing_version_yields_indeterminate`: Verifies missing target version produces `INDETERMINATE`.
10. `test_nested_configuration_missing_environmental_info_yields_indeterminate`: Verifies missing OS context yields `INDETERMINATE` configuration evaluation.
11. `test_nested_configuration_not_applicable`: Verifies that when environmental criteria fail, configuration evaluates to `NOT_APPLICABLE`.
12. `test_empty_child_nodes_and_empty_matches`: Verifies safe handling of empty match sequences and child nodes without matching criteria.
13. `test_audit_scenario_8_reproduction`: End-to-end reproduction of Audit Scenario 8: OpenSSH 8.2p1 on Ubuntu Linux 22.04 with nested AND/OR tree. Produces exactly 1 Finding with `VerificationStatus.UNVERIFIED` and zero `AttackTransition` entities.
14. `test_audit_scenario_8_missing_env_info_indeterminate`: Verifies Scenario 8 with missing Ubuntu context produces `INDETERMINATE` and 0 synthesized findings.

### 5.2 Integration Tests (`tests/test_vulnerability_integration.py`)

Added test class `TestEngineBundleResolution` with 2 tests:

1. `test_resolve_bundle_nonexistent_file_raises_file_not_found`: Confirms `FileNotFoundError` is raised when passing an invalid file path.
2. `test_resolve_bundle_valid_json_string_succeeds`: Confirms valid JSON string is parsed into `SecurityAssessmentBundle` without encountering dead code.

---

## 6. Audit Scenario 8 Reproduction: Before and After

| Metric | Before Fix (Audit Finding) | After Fix (Verified) |
|---|---|---|
| **Target Software** | OpenSSH 8.2p1 | OpenSSH 8.2p1 |
| **Host Context** | `os_family="linux"`, `os_release="22.04"` | `os_family="linux"`, `os_release="22.04"` |
| **Advisory Structure** | Outer `AND` (Child 1: OpenSSH `<= 8.4p1`, Child 2: Ubuntu 22.04) | Outer `AND` (Child 1: OpenSSH `<= 8.4p1`, Child 2: Ubuntu 22.04) |
| **`evaluate_nvd_configurations`** | `APPLICABLE` | `APPLICABLE` |
| **`matched_cpe` Extraction** | `None` (searched only root `cpe_matches`) | `cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*` |
| **Correlation Outcome** | Match discarded (`0` matches) | Match accepted (`1` match) |
| **Synthesized Findings** | `0` findings (silent false negative) | **`1` Finding** (`FindingType.VULNERABILITY`) |
| **Verification Status** | N/A | `VerificationStatus.UNVERIFIED` |
| **Finding Severity** | N/A | `high` (CVSS 7.5 mapped to HIGH) |
| **Attack Transitions** | 0 | **0** (Invariant preserved) |

---

## 7. Epistemic Invariant Compliance

The system preserves all architectural boundaries and epistemic invariants:
- **Zero Attack Transitions:** `test_audit_scenario_8_reproduction` explicitly asserts that the enriched output bundle contains `0` transitions (`len(bundle.transitions) == 0`). Vulnerability correlation produces `Finding` and `Evidence` entities; transition generation remains exclusively deferred to M12.
- **Three-Valued Logic Intact:** Configuration trees are not flattened. Evaluation retains `APPLICABLE`, `NOT_APPLICABLE`, and `INDETERMINATE`.
- **Confidence Preservation:** Software evidence confidence (`HIGH`) is preserved in the synthesized finding evidence chain.

---

## 8. Verification Results

### 8.1 Targeted Vulnerability Test Suite
```text
Command: $env:PYTHONPATH = "src"; & .\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_vulnerability_*.py" -v
Result: Ran 371 tests in 0.948s
Status: OK
Exit Code: 0
```

### 8.2 Full Repository Test Suite
```text
Command: $env:PYTHONPATH = "src"; & .\.venv\Scripts\python.exe -m unittest discover -s tests -v
Result: Ran 1024 tests in 1.095s
Status: OK
Exit Code: 0
```

### 8.3 Bytecode Compilation
```text
Command: & .\.venv\Scripts\python.exe -m compileall -q main.py src tests
Result: Clean compilation, no syntax errors, no warnings
Exit Code: 0
```

### 8.4 Whitespace and Formatting Check
```text
Command: git diff --check
Result: Clean, no whitespace or indentation violations
Exit Code: 0
```

---

## 9. Verification Summary Table

| Check | Target | Tests / Target Files | Duration | Exit Code | Result |
|---|---|---|---|---|---|
| **Targeted Correlator Tests** | `tests.test_vulnerability_correlator` | 34 tests | 0.009s | 0 | PASS |
| **Targeted Integration Tests** | `tests.test_vulnerability_integration` | 12 tests | 0.041s | 0 | PASS |
| **All Vulnerability Tests** | `test_vulnerability_*.py` | 371 tests | 0.948s | 0 | PASS |
| **Full Repository Test Suite** | `tests/` | 1,024 tests | 1.095s | 0 | PASS |
| **Bytecode Compilation** | `main.py`, `src/`, `tests/` | All source modules | 0.150s | 0 | PASS |
| **Git Diff Whitespace Check** | Working tree diff | All modified lines | 0.040s | 0 | PASS |

---

## 10. Conclusion and Readiness for M12

With the successful resolution of **SEC-HIGH-01** and **SEC-LOW-01**:
1. All nested and compound NVD vulnerability configurations correlate reliably against host and software targets.
2. The entire M11 vulnerability intelligence subsystem (M11.1 through M11.5) is fully verified and consistent with the M8 domain contracts.
3. The repository maintains **1,024 passing tests** with 0 regressions.
4. M11 is complete and ready for integration with **M12 (Attack Transition Derivation & Graph Construction)**.
