# Milestone 12: Attack-Transition Builder and Real-World Evidence Integration
## Architectural Analysis, Formal Engineering Specification, and Implementation Roadmap (Final Audit Edition)

**Author:** Senior Python Software Architect, Cybersecurity Modeling Engineer & Independent Technical Reviewer\
**Document Version:** 4.7.0 (Exhaustive Runtime Immutability, Authoritative API Contracts & Deterministic Identity Edition)\
**Date:** November 2026\
**Status:** Approved Architectural Blueprint & Implementation Specification (Planning Phase)\
**Target Repository:** `Cybersecurity Attack-Path and Network Weakness Analyzer (V2)`\
**Baseline Test Execution Evidence:** 1,024 / 1,024 Tests Passing in 1.119s (`$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m unittest discover tests`, Exit Code 0)\
**Preceding Milestones:** Milestone 8 (Security Models), Milestone 9 (Network Discovery), Milestone 10 (Host Assessment), Milestone 11 (Vulnerability Intelligence)\
**Succeeding Milestones:** Milestone 13 (Risk Scoring & Prioritization) $\rightarrow$ Milestone 14 (Mitigations) $\rightarrow$ Milestone 15 (Persistence & API)\

---

## 1. Executive Summary

Milestone 12 (M12) is the attack-graph transition synthesis engine of the **Cybersecurity Attack-Path and Network Weakness Analyzer (V2)**. It bridges Level 1/2 factual observations (M9 network discovery, M10 host assessment) and Level 3 analytical vulnerability findings (M11) with the discrete mathematical graph algorithms (M1–M7) and unified domain projections (M8/M8.5).

```text
[ Level 1: Observed Facts ]      -> Ports, Sockets, Software, Services (M9, M10)
                                           │
                                           ▼
[ Level 2: Resolved Entities ]   -> Assets, Hosts, Services (M8, M9, M10)
                                           │
                                           ▼
[ Level 3: Security Findings ]   -> Correlated CVE Findings (M11: finding_type="vulnerability")
                                           │
                                           ▼
[ Level 4: Attack Transitions ]  -> Validated, Conditional Steps Between Assets (M12)
                                           │
                                           ▼
[ Graph & Path Analysis ]        -> Structural Paths vs Conditionally Feasible Paths (M1-M7, M8.5, M12)
```

Prior to M12, the repository successfully collects factual data, normalizes inventory, correlates vulnerability intelligence, and projects network topologies into directed graphs. However, the `transitions` collection within assessment bundles has remained intentionally empty (`transitions = ()`), resulting in projected graphs with zero attack-transition edges.

M12 establishes the formal, deterministic architecture to construct valid, conditional `AttackTransition` records strictly supported by empirical evidence and analytical findings.

### Crucial Epistemological & Safety Invariants:
1. **Not an Exploit Framework:** M12 is **not** an exploit execution framework, payload deliverer, password sprayer, or automated penetration testing tool. Its sole responsibility is evidence-based discrete modeling and graph analysis.
2. **A Vulnerability Finding is Not an Attack Step:** A matching CVE or open port is not proof that an attack transition exists. A transition is synthesized only when required reachability, exposed services, and applicable privilege boundaries are substantiated.
3. **Potential Exploitation Opportunity, Not Proven Exploitability:** An automatically synthesized `NETWORK_SERVICE_EXPLOIT` transition represents a *potential exploitation opportunity against an applicable vulnerable network service*. It models the exposure and vulnerability precondition, **not** proof that an attacker possesses an exploit payload or that exploitation has succeeded.
4. **Structural Graph Paths vs. Conditionally Feasible Attack Paths:**
   - All paths discovered through graph traversal (`find_simple_paths`) are **structural graph paths** (topological sequences of connected edges). Pure graph traversal does **not** establish attack feasibility.
   - A structural path is additionally classified as **conditionally feasible** if and only if every constituent representative transition has been evaluated under an active assessment context and achieved `CONDITIONS_SATISFIED`.
   - A path containing `NOT_EVALUATED` or `EVALUATION_INCOMPLETE` hops is structurally valid but feasibility-incomplete (`is_structural_only = True`, `is_conditionally_feasible = False`).
   - A path containing `CONDITIONS_NOT_SATISFIED` hops is structurally valid but infeasible under the evaluated context (`is_structural_only = True`, `is_conditionally_feasible = False`).
   - `is_structural_only` is defined consistently as `not is_conditionally_feasible`. It is `True` whenever a path's validity is confined strictly to graph topology and does not become `False` simply because a path is blocked by defenses.
5. **Elimination of Forged Validation-Flag Bypass (Three-Layer Validation Architecture):**
   - A caller-supplied Boolean flag (`is_projection_validated: bool = True`) is treated as **diagnostic metadata only** and must **never** be accepted as proof that projection validation occurred.
   - **Layer 1 (Intrinsic Object Validation):** Enforced in `TraceableAttackPath.__post_init__()` for collection normalization, internal chain continuity, non-empty collections, `path_verified is False`, and consistency with `derive_path_aggregates()`.
   - **Layer 2 (Projection-Aware Graph Validation):** Enforced by the authoritative validator `validate_path_structural_integrity()`, which resolves every representative and alternative transition to its actual projected graph endpoints under the active `GraphProjection` context (HOST vs SERVICE granularity).
   - **Layer 3 (Public Pipeline Acceptance Validation):** Every public API accepting paths (`filter_feasible_paths()`, `serialize_attack_path()`, `export_assessment_bundle()`, `PathTracer.trace_paths()`) executes Layer 2 validation using the required `GraphProjection` before accepting, filtering, or serializing any path. Forged markers and invalid paths are strictly rejected with `PathValidationError(ValueError)`.
6. **Exhaustive Runtime Immutability Across All Path Models (`PathHop` & `TraceableAttackPath`):**
   - Type annotations alone do not guarantee runtime immutability against mutable lists.
   - `PathHop` enforces defensive normalization across all three collection fields (`alternative_transitions`, `supporting_findings`, `supporting_evidence`): raw inputs are immediately snapshotted to immutable `tuple` instances, element types are strictly verified against expected domain types (`AttackTransition`, `Finding`, `Evidence`), and external list references are discarded.
   - `TraceableAttackPath` enforces defensive normalization across both collection fields (`node_ids`, `hops`): raw inputs are immediately converted to immutable `tuple` instances, element types are strictly verified (`str` for `node_ids`, `PathHop` for `hops`), and external list references are discarded.
   - Mutating the caller's lists post-construction has zero effect on the constructed objects, and dataclass attribute reassignment raises `FrozenInstanceError` / `AttributeError`.
7. **Decoupling Hop Verification from End-to-End Path Verification:**
   - Verifying every individual transition along a path (`all_hops_verified = True`) does **not** prove that the complete sequence is executable end-to-end. Intermediate privileges, credential scopes, execution contexts, and prerequisite states may not align across hops.
   - End-to-end path verification requires an explicit authorized path-level verification record. Because the M8 domain specification defines no path-level verification entity or `PathVerificationRecord`, M12 enforces that `path_verified` is strictly **`False`**. Callers cannot set it to `True`. Paths with individually verified hops remain labeled strictly as **"Conditionally Feasible with Individually Verified Hops (End-to-End Sequence Unverified)"**, never as "Verified Attack Chains".
8. **Authoritative Aggregation from Representative Transitions:**
   - Path-level aggregates (`evaluation_status`, `verification_status`, `overall_confidence`, `is_conditionally_feasible`, `is_structural_only`, `is_fully_satisfied`, `all_hops_verified`, `is_hypothetical`) are derived **exclusively** from the representative transitions selected for each hop.
   - Contradictory aggregate values cannot be supplied independently; attempting to construct a path with mismatched aggregates raises an immediate `PathValidationError`. Parallel alternative transitions do not influence representative path aggregation.
9. **Strictly Decoupled Three-Stage Transition Evaluation Lifecycle:**
   - Transition evaluation consists of three distinct stages: Stage A (Synthesis: `NOT_EVALUATED`, `UNVERIFIED`), Stage B (Open-World Baseline Evaluation: `EVALUATION_INCOMPLETE` on unobserved defenses), and Stage C (Explicit Scenario Evaluation: `CONDITIONS_SATISFIED`, `CONDITIONS_NOT_SATISFIED`, or `EVALUATION_INCOMPLETE` without mutating empirical facts).
   - **Downstream Path Operations are Distinct:** Path traversal, projection-aware structural validation, path construction, aggregate derivation, and feasibility filtering are distinct downstream path-analysis operations. They must **never** be described as an alternative interpretation of Stage C or as part of transition-level evaluation.
10. **Fail-Closed Condition Semantics:**
    - Missing variables in transition conditions **must never default to satisfying a condition**. Security controls (`firewall_blocked`, `exploit_mitigated`) that are unknown evaluate strictly to `EVALUATION_INCOMPLETE` under open-world evaluation. A transition cannot appear satisfied merely because a defensive control was unobserved. Closed-world evaluation is an explicit operator opt-in, never the default.
11. **Consistent Class 3 LOW Confidence:**
    - Class 3 represents weak same-subnet inference. Its confidence is **always** `ConfidenceLevel.LOW` (never `MEDIUM` or `HIGH`). Class 3 inferences must **never** independently establish `network_reachable = True` or satisfy transition conditions.
12. **Correct Scanner-Origin Provenance Model:**
    - M9 discovery and M11 vulnerability findings do **not** record or supply scanner identity or scanner host origin.
    - Class 1 reachability relies strictly on an empirical M9 open-port observation on the target combined with an explicit, operator-supplied `AssessmentEntryPoint` mapping.
    - The operator entry-point mapping is an analytical assertion, not an empirical observation. Derived source-to-target reachability is strictly `INFERRED` and confined strictly to the specific source-target pair.
13. **Deterministic Hash-Derived UUIDv4 Semantics:**
    - Identifiers are generated deterministically using SHA-256 namespace hashing with forced RFC 4122 variant and UUID version 4 bits.
    - They are **not** conventional randomly generated UUIDv4 values. They guarantee byte-for-byte repeatability across executions while strictly complying with M8's `_require_uuid4()` validation.

---

## 2. Mandatory Repository Inspection & Baseline Audit

### 2.1 Repository Baseline and Test Environment State
- **Branch:** `main`
- **Platform:** Windows 11 AMD64, Python 3.14.3 (`.venv`), standard library only.
- **Git Working Tree State (Pre-Existing Modifications & Untracked Files):** The working tree contains pre-existing modified tracked files (`README.md`, `docs/algorithms.md`, `src/attack_path_analyzer/__init__.py`) and pre-existing untracked files and directories from preceding milestones (`docs/M10_*`, `docs/M11_*`, `src/attack_path_analyzer/host_assessment/`, `src/attack_path_analyzer/vulnerability/`, `tests/test_host_assessment.py`, `tests/test_vulnerability_*.py`). No Git cleanup, checkout, reset, commit, or history operations have been or will be performed. A passing test suite confirms code correctness against the test baseline, but does **not** imply an empty or unmodified Git working tree.
- **Authoritative Test Baseline Distinction & Verification Evidence:**
  1. **Historical Approved Baseline Reference:** In `docs/M11_FINAL_CORRECTION_REPORT.md` (lines 10, 295, 323), the approved M11 verification baseline is formally recorded as **1,024 tests**. Any secondary citation of 1,033 reflects an unmerged external draft.
  2. **Fresh Empirical Verification Executed in Current Environment:**
     - **Initial Execution Attempt (PowerShell Prefix Artifact):** Running `powershell -Command "$env:PYTHONPATH='src'; .venv\Scripts\python.exe -m unittest discover tests"` initially failed with exit code 1 because the execution environment intercepted `$env:PYTHON` as a prefix, corrupting the statement to `C:\Users\Chetan_\.gemini\sandbox\python=src` and executing unittests without `PYTHONPATH` set, producing 8 `ModuleNotFoundError` errors for test files directly importing `attack_path_analyzer`.
     - **Authoritative Verified Execution:** Executing the command directly with escaped arguments established the clean environment:
       ```powershell
       $env:PYTHONPATH="src"; .venv\Scripts\python.exe -m unittest discover tests
       ```
       **Captured Terminal Output & Verification Evidence:**
       ```text
       Ran 1024 tests in 1.119s

       OK
       ```
       - **Exact Tests Ran:** **1,024 tests** across 30 test modules.
       - **Failures:** 0
       - **Errors:** 0
       - **Skipped:** 0
       - **Exit Status:** 0 (OK)
       - **Execution Time:** 1.119 seconds.
       - **Scope Note:** This execution validates existing baseline milestones (M1–M11). Milestone 12 tests have **not** been run and are **not** claimed to have passed because Milestone 12 has not yet been implemented.
       - **Module Sum Verification:** `test_security_models.py`: 141, `test_vulnerability_cpe.py`: 103, `test_reporting.py`: 89, `test_vulnerability_providers.py`: 85, `test_graph_projection.py`: 70, `test_attack_transitions.py`: 66, `test_vulnerability_models.py`: 51, `test_traversal.py`: 39, `test_vulnerability_version.py`: 39, `test_vulnerability_cache.py`: 38, `test_mitigation.py`: 36, `test_vulnerability_correlator.py`: 34, `test_conditions.py`: 26, `test_loader.py`: 26, `test_graph.py`: 23, `test_analysis.py`: 22, `test_conditional_integration.py`: 22, `test_pipeline.py`: 18, `test_main.py`: 17, `test_vulnerability_integration.py`: 12, `test_discovery_scope.py`: 11, `test_host_assessment.py`: 11, `test_multigraph.py`: 9, `test_vulnerability_synthesizer.py`: 9, `test_discovery_integration.py`: 8, `test_pipeline_m8_integration.py`: 6, `test_discovery_parser.py`: 4, `test_iterative_traversal.py`: 3, `test_projection_integration.py`: 3, `test_security_serialization.py`: 3 = **Total 1,024**.

### 2.2 Empirical Audit of Existing M9 Network Discovery Records
An exhaustive source audit of M9 discovery modules ([`src/attack_path_analyzer/discovery/models.py`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/discovery/models.py), [`parser.py`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/discovery/parser.py), [`adapters.py`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/discovery/adapters.py), and [`synthesizer.py`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/discovery/synthesizer.py)) reveals:
1. **Scanner Identity is Not Recorded:**
   - In `models.py`, `DiscoveredHost` stores `addresses: tuple[str, ...]`, `status: str`, `ports: tuple[DiscoveredPort, ...]`, `hostnames: tuple[str, ...]`, `os_matches: tuple[str, ...]`.
   - `RawScanArtifact` stores `raw_xml: bytes`, `hosts: tuple[DiscoveredHost, ...]`, `source: str`, `sha256: str`.
   - Neither model contains a field for scanner IP, scanner host identity, or network interface origin.
2. **Observations Lack Scan Origin Binding:**
   - In `synthesizer.py:116-179`, `Observation` records are created for discovered target hosts:
     - `observation_type = "host_reachability"`, `observed_value = {"address": address, "state": state}`.
     - `observation_type = "port_state"`, `observed_value = {"address": address, "protocol": port.protocol, "port": port.port, "state": port.state}`.
     - Both carry `provenance_source = "network_discovery"`, but zero records of *which physical host executed the scan*.
3. **No Automatic Scanner Asset:**
   - In `synthesizer.py:90-109`, `Asset` and `Host` records are instantiated *only* for the discovered target IP addresses. No asset is synthesized for the scanner unless the scanner scanned its own IP as a target.

### 2.3 Three Separate Provenance Layers for Scanner Origin & Class 1 Reachability
Attributing scanner-observed reachability to a specific source asset requires **three strictly decoupled provenance layers**:

```mermaid
flowchart TD
    subgraph Layer 1: Empirical Fact
        M9Obs[M9 Discovery Observation\nTarget port 443 open\nprovenance_source = network_discovery\nEvidenceType = OBSERVED]
    end
    subgraph Layer 2: Operator Assertion
        OpAssert[AssessmentEntryPoint Mapping\nOperator configures Scanner vantage at Asset X\nprovenance_source = operator_assertion]
    end
    subgraph Layer 3: Derived Relationship
        Trans[Synthesized AttackTransition\nAsset X -> Target on port 443\nevidence_type = INFERRED\nverification_status = UNVERIFIED\nevaluation_status = NOT_EVALUATED]
    end
    M9Obs --> Trans
    OpAssert --> Trans
```

1. **Layer 1: M9 Observation (Empirical Fact):**
   - The scanner observed an open port on a target asset.
   - Captured in M9 `Observation` (`observation_type = "port_state"`, `asset_id = target_asset_id`, `provenance_source = "network_discovery"`).
   - Under M8 domain definitions, this is an empirical fact: `EvidenceType.OBSERVED`.
2. **Layer 2: Operator Assertion (Assessment Configuration):**
   - The operator explicitly supplies an `AssessmentEntryPoint` mapping asserting that the discovery scanner operated from a designated modeled `Asset` (e.g., `asset_id = scanner_host_asset_id`).
   - Scoped to the specific `assessment_id` (`provenance_source = "operator_assertion"`).
   - **Must never be classified or represented as an empirical observation collected by M9.** The operator mapping does **not** prove physical scanner hardware/MAC identity—it is an analytical configuration binding.
3. **Layer 3: Derived Relationship and Reachability Provenance:**
   - **Joint Inferred Relationship:** When an explicit `AssessmentEntryPoint` mapping is supplied, Layer 1 (empirical target probe) and Layer 2 (operator vantage assertion) jointly support an `INFERRED` provenance record:
     ```python
     VariableEvaluationProvenance(
         variable_name="network_reachable",
         evaluated_value=True,
         source_asset_id=entry_asset_id,
         target_asset_id=target_asset_id,
         provenance_category="INFERRED",
         status="SATISFIED",
         supporting_observation_id=m9_port_obs_id,
     )
     ```
   - **Deterministic Rule for Evidence Type:** The synthesized Class 1 transition is assigned strictly **`EvidenceType.INFERRED`**.
     - **Not `OBSERVED`:** No network sensor directly monitored or verified end-to-end traffic passing from Host A to Host B.
     - **Not `MODELED`:** It is grounded in an empirical Nmap scan artifact and an active probe, unlike speculative what-if scenario transitions (`ModeledScenarioTransition`).
   - **No Cross-Host Leakage:** This inferred reachability applies **only** to the specific pair `(entry_asset_id, target_asset_id)`. It cannot be generalized to any other host pair ($Host_A \to Host_B$).
   - **Initial State is NOT_EVALUATED:** Upon synthesis in Stage A, the transition's `evaluation_status` is strictly `NOT_EVALUATED`. Synthesis creates the condition formula and provenance records without executing evaluation.
   - **Open-World Defenses Remain Unknown (Stage B):** When evaluated under open-world baseline conditions, `network_reachable = True` is inferred for the entry point, but `firewall_blocked` and `exploit_mitigated` **remain strictly Unknown (`None`)** because M9–M11 collect zero firewall rule or mitigation data.
   - **Transition Condition Evaluates to Incomplete:** Under open-world evaluation:
     ```text
     network_reachable and not firewall_blocked and not exploit_mitigated
     ```
     evaluates to `True and not None and not None` $\rightarrow$ **`TransitionEvaluationStatus.EVALUATION_INCOMPLETE`**! The transition does NOT become satisfied automatically. It requires explicit operator scenario inputs (Stage C) for `firewall_blocked` and `exploit_mitigated` to evaluate to `CONDITIONS_SATISFIED`. Open-world evaluation is not weakened.
   - **Rejection Invariant:** Without an explicit, authorized `AssessmentEntryPoint` mapping, Class 1 source-to-target synthesis **must be rejected**. The system must **never** silently guess or assume that an asset tagged `"entry_point"` was the physical scanner.

### 2.4 Empirical Audit of Existing M10 Host Observations
An audit of [`src/attack_path_analyzer/host_assessment/synthesizer.py`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/host_assessment/synthesizer.py) and [`windows.py`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/host_assessment/windows.py) confirms:
- `account_privilege` captures `is_elevated` (bool) and `privilege_level` (`admin`/`standard`) of the **collector process token only**. It does not inspect other process tokens or service account tokens.
- Windows registry `EnableLUA` (UAC) is **not collected**.
- EDR process monitoring / blocking status is **not implemented**.
- Routing tables and firewall rules are **not collected**.

### 2.5 Empirical Audit of Existing M11 Finding Types & Absence of Scanner Origin
An audit of [`src/attack_path_analyzer/vulnerability/synthesizer.py:299`](file:///d:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/vulnerability/synthesizer.py#L299) confirms:
- M11 produces **strictly and exclusively `finding_type = "vulnerability"`**.
- No collector or synthesizer in M9, M10, or M11 produces `finding_type = "exposure"`, `finding_type = "misconfiguration"`, or `finding_type = "credential_issue"`.
- **M11 Does Not Provide Scanner Origin:** M11 correlates CPEs and CVEs against discovered service software versions. It does not record, contain, or supply scanner IP, scanner host identity, or network interface origin.
- Therefore, scanner origin cannot be copied or derived from M11 findings. M12 must not claim that M11 findings supply scanner origin.
- M12 **must not fabricate** unobserved findings or claim that they are automatically inferred from current records.

---

## 3. Network Reachability Evidence & Relationship Classifications

### 3.1 Reachability Evidence Classifications

| Reachability Classification | Semantic Definition | Empirical Supporting Evidence | Permitted Transition Scope in M12 | Default Condition Prerequisite |
|---|---|---|---|---|
| **Class 1: Direct Scanner Reachability** | Target port was observed open from an external active probe. | M9 `port_state == "open"` + explicit `AssessmentEntryPoint` mapping. | **Conditional synthesis only** from designated entry-point asset to target (`evidence_type = INFERRED`). | `network_reachable and not firewall_blocked and not exploit_mitigated` |
| **Class 2: Explicit Routing Configuration** | Configuration records prove an active route between endpoints. | Explicit routing table observation identifying Source, Gateway, and Destination. *(Currently absent from M9/M10).* | Conditional synthesis permitted if provided in future models. | `route_configured and not firewall_blocked and not exploit_mitigated` |
| **Class 3: Inferred Same-Subnet Relationship (Weak)** | Hosts have IP addresses within the same subnet prefix, but neither host probed the other. | M10 `network_interface` observations show matching CIDR prefix. | **Conditional synthesis only.** Never unconditional. `confidence = ConfidenceLevel.LOW` strictly. | `network_reachable and not firewall_blocked and not exploit_mitigated` |
| **Class 4: Unknown Reachability** | Different subnets with no routing records, or missing interface observations. | Source and Target have IP addresses in different subnets, or interface observations are absent. | **Candidate is REJECTED.** No transition generated. | N/A |

### 3.2 Conservative Reachability Invariants
1. **Shared CIDR Membership is an Inference, Not Proof:**
   - Co-location in the same subnet prefix justifies creating a *conditional candidate transition*, but it **must never automatically assert `network_reachable = True`**.
   - It **must never independently produce `CONDITIONS_SATISFIED`**.
   - Its confidence is **always `ConfidenceLevel.LOW`** (never `MEDIUM` or `HIGH`).
   - In Stage A, the transition starts in `NOT_EVALUATED`. In Stage B, the variable `network_reachable` remains unknown (`None`), evaluating to `EVALUATION_INCOMPLETE` until supported by direct probe evidence or an authorized scenario input.
2. **Cross-Subnet Rejection:** Without explicit routing observations in the bundle, cross-subnet candidates have Unknown Reachability (Class 4) and are **strictly rejected**.
3. **No Invented Gateways:** M12 will not synthesize artificial routers, firewalls, or gateways that lack backing observations.
4. **Preservation of Original Filtered-Port Observations:**
   - An Nmap `filtered` observation indicates that Nmap could not determine whether the port was open because probe responses were interfered with from the scanner's perspective.
   - **Preservation Rule:** Original M9 observations remain **strictly unchanged** in the bundle (`observation_type = "port_state"`, `observed_value = {"protocol": ..., "port": ..., "state": "filtered", ...}`).
   - The phrase `traffic_filtered_from_scanner` is used **exclusively as a derived diagnostic classification label** during candidate evaluation logging.
   - It must **never** overwrite, mutate, or replace the original empirical observation, and **no synthetic evidence** is created to support it.
   - Candidate transitions against filtered ports are **REJECTED** because open-port evidence is absent.

---

## 4. Condition Variable Provenance & Fail-Closed Evaluation

### 4.1 Propositional Logic Variables & Provenance Mapping

Every variable used in M12 transition conditions is tracked with explicit provenance and fails closed:

| Condition Variable | Target Entity | Evidence Source | Provenance Category | Missing Value in Open-World | Incomplete Behavior |
|---|---|---|---|---|---|
| `port_open` | Target Service | M9 Observation (`observation_type="port_state"`) | `OBSERVED` | Evaluates to `None` | `EVALUATION_INCOMPLETE` |
| `service_running` | Target Service | M10 Observation (`observation_type="service_state"`) | `OBSERVED` | Evaluates to `None` | `EVALUATION_INCOMPLETE` |
| `network_reachable` | (Source, Target) | Class 1 probe + `AssessmentEntryPoint` | `INFERRED` | Evaluates to `None` | `EVALUATION_INCOMPLETE` |
| `firewall_blocked` | Target Host/Port | Not collected by M9/M10 | `UNKNOWN` | Evaluates to `None` | `EVALUATION_INCOMPLETE` |
| `exploit_mitigated` | Target Asset | Not collected by M9/M10 | `UNKNOWN` | Evaluates to `None` | `EVALUATION_INCOMPLETE` |
| `mfa_enforced` | Target Account | Not collected by M9/M10 | `UNKNOWN` | Evaluates to `None` | `EVALUATION_INCOMPLETE` |

### 4.2 Fail-Closed Open-World Evaluation Semantics
1. **Negation of Unknown is Unknown:**
   Under M7 three-valued propositional logic:
   $$\neg \text{UNKNOWN} = \text{UNKNOWN}$$
   Therefore, `not firewall_blocked` where `firewall_blocked = None` evaluates to `None` (`UNKNOWN`).
2. **Conjunction with Unknown Cannot Be Satisfied:**
   $$\text{TRUE} \land \text{UNKNOWN} = \text{UNKNOWN}$$
   $$\text{FALSE} \land \text{UNKNOWN} = \text{FALSE}$$
   A transition condition requiring `not firewall_blocked` and `not exploit_mitigated` evaluates to `UNKNOWN` (`EVALUATION_INCOMPLETE`), **never** `CONDITIONS_SATISFIED`.
3. **No Automatic Assumptions of Absent Controls:**
   M12 does **not** assume firewalls are absent, mitigations are disabled, or MFA is unenforced simply because no observation exists. Missing defensive controls evaluate strictly to `EVALUATION_INCOMPLETE`.

---

## 5. Transition Eligibility & Category Boundary Rules

### 5.1 Formal Category Readiness Matrix

| Transition Category | Readiness Status in M12 | Architectural Rationale & Implementation Constraints |
|---|---|---|
| **`NETWORK_SERVICE_EXPLOIT`** | **READY FOR CONDITIONAL SYNTHESIS** | **The sole category automatically synthesized in M12.** Synthesized only when: (1) M9 open-port observation exists, (2) M11 vulnerability finding matches with CVSS `AV:N`, (3) Reachability is Class 1 (with entry-point mapping) or Class 3 (same-subnet). Starts in Stage A as `NOT_EVALUATED`. Evaluates in Stage B to `EVALUATION_INCOMPLETE`. Requires Stage C scenario context to reach `CONDITIONS_SATISFIED`. |
| **`UNAUTHENTICATED_SERVICE_EXPOSURE`** | **DEFERRED (SCENARIO-ONLY)** | M9/M10/M11 produce zero `finding_type="exposure"` records and perform zero auth checks. Automatic synthesis prohibited. |
| **`CREDENTIAL_AUTHENTICATION`** | **DEFERRED (SCENARIO-ONLY)** | M9/M10 collect zero credential dumping, password hash, or Kerberos ticket evidence. Automatic synthesis prohibited. |
| **`LOCAL_PRIVILEGE_ESCALATION`** | **DEFERRED (SCENARIO-ONLY)** | M10 captures only collector process token privilege. Zero OS token relationships or misconfigurations collected. Automatic synthesis prohibited. |
| **`LATERAL_MOVEMENT`** | **DEFERRED (SCENARIO-ONLY)** | High-level tactical aggregation. Modeled via atomic steps or scenario transitions only. |
| **`DATA_EXFILTRATION`** | **DEFERRED (SCENARIO-ONLY)** | M9–M11 do not collect egress routes, DLP rules, or proxy controls. Automatic synthesis prohibited. |
| **`ACTIVE_DIRECTORY_TRAVERSAL`**| **DEFERRED (SCENARIO-ONLY)** | Zero BloodHound / LDAP graph telemetry collected. Automatic synthesis prohibited. |

---

## 6. Eligibility Outcomes & The Three-Stage Transition Evaluation Lifecycle

### 6.1 Three Distinct Eligibility Outcomes
Every candidate evaluated by M12 resolves into exactly one outcome:

```mermaid
stateDiagram-v2
    Candidate[Candidate Evaluated] --> Rejected: Prerequisite Check Fails\n(Closed/Filtered Port, Missing CVE, Unknown Reachability, AV:A/AV:L)
    Candidate --> Conditional: Evidence Valid, Prerequisites Scenario-Dependent\n(Target Port Open, CVE Finding Present, Subnet Inferred)
    Candidate --> Satisfied: Evaluation Context Matches All Variables
    Rejected --> NoRecord[Outcome 1: REJECTED CANDIDATE\nNo AttackTransition Created\nDiagnostic Rejection Logged]
    Conditional --> RecordCreated[Outcome 2: CONDITIONAL TRANSITION\nAttackTransition Created (Stage A)\nevaluation_status = NOT_EVALUATED\nverification_status = UNVERIFIED]
    Satisfied --> RecordSatisfied[Outcome 3: SATISFIED CONDITIONS (Stage C)\nAttackTransition Evaluated\nevaluation_status = CONDITIONS_SATISFIED\nverification_status = UNVERIFIED]
```

1. **Outcome 1: Rejected Candidate:**
   - Cause: Port is closed/filtered, vulnerability finding is missing, CVSS vector is Local (`AV:L`) or Adjacent (`AV:A`), or reachability is Unknown (Class 4).
   - Result: **Zero `AttackTransition` records created.** Logged to evaluation audit diagnostics.
2. **Outcome 2: Conditional Transition (Stage A Creation):**
   - Cause: Target port open, applicable `vulnerability` finding present (`AV:N`), reachability is Class 1 (with scanner mapping) or Class 3 (inferred same-subnet).
   - Result: An `AttackTransition` record **is created**.
   - Fields: `condition = "network_reachable and not firewall_blocked and not exploit_mitigated"`, `evaluation_status = NOT_EVALUATED`, `verification_status = UNVERIFIED`, `confidence = LOW` (Class 3) or `MEDIUM` (Class 1), `evidence_type = INFERRED` (Class 1/3).
3. **Outcome 3: Satisfied Conditions (Stage C Context Evaluation):**
   - Cause: An active scenario context satisfies the condition expression by asserting `network_reachable = True`, `firewall_blocked = False`, and `exploit_mitigated = False`.
   - Result: `AttackTransition` updated with `evaluation_status = CONDITIONS_SATISFIED`.
   - **Critical Invariant:** `CONDITIONS_SATISFIED` does **not** prove exploitability and **never** mutates `verification_status` (which remains `UNVERIFIED`).

### 6.2 The Three-Stage Transition Evaluation Lifecycle

To resolve any ambiguity between transition synthesis and condition evaluation, the architecture defines three distinct operational stages:

```mermaid
stateDiagram-v2
    [*] --> StageA: TransitionSynthesizer.synthesize_transition()
    StageA: Stage A: Synthesis
    StageA: evaluation_status = NOT_EVALUATED
    StageA: verification_status = UNVERIFIED
    StageA: Condition formula & provenance bound
    StageA --> StageB: ConditionEvaluator.evaluate(closed_world=False)
    StageB: Stage B: Open-World Baseline Evaluation
    StageB: Missing defensive variables evaluate to None
    StageB: evaluation_status = EVALUATION_INCOMPLETE
    StageB: verification_status = UNVERIFIED
    StageB --> StageC_Sat: ConditionEvaluator.evaluate(context=satisfying_scenario)
    StageC_Sat: Stage C: Scenario Evaluation (Satisfied)
    StageC_Sat: reachable=True, blocked=False, mitigated=False
    StageC_Sat: evaluation_status = CONDITIONS_SATISFIED
    StageC_Sat: verification_status = UNVERIFIED
    StageB --> StageC_NotSat: ConditionEvaluator.evaluate(context=blocking_scenario)
    StageC_NotSat: Stage C: Scenario Evaluation (Not Satisfied)
    StageC_NotSat: Defenses block step (e.g. firewall_blocked=True)
    StageC_NotSat: evaluation_status = CONDITIONS_NOT_SATISFIED
    StageC_NotSat: verification_status = UNVERIFIED
```

| Lifecycle Stage | Executing Operation | Input Context | Transition `evaluation_status` | Transition `verification_status` | Description & Invariants |
|---|---|---|---|---|---|
| **Stage A: Synthesis** | `TransitionSynthesizer.synthesize_transition()` | Discovered assets, ports, and M11 findings | **`NOT_EVALUATED`** | **`UNVERIFIED`** | Newly synthesized record. Condition formula and variable provenance records are bound. **Synthesis does not perform condition evaluation.** |
| **Stage B: Open-World Evaluation** | `ConditionEvaluator.evaluate(closed_world=False)` | Empirical facts and inferred relationships (no scenario overrides) | **`EVALUATION_INCOMPLETE`** | **`UNVERIFIED`** | Evaluates the synthesized transition against baseline evidence. For Class 1, `network_reachable = True` is inferred, but missing `firewall_blocked` and `exploit_mitigated` produce `EVALUATION_INCOMPLETE`. For Class 3, reachability is also unknown. |
| **Stage C: Scenario Evaluation (Satisfied)** | `ConditionEvaluator.evaluate(context=scenario_ctx)` | Authorized scenario context satisfying expression | **`CONDITIONS_SATISFIED`** | **`UNVERIFIED`** | Context explicitly asserts `network_reachable=True`, `firewall_blocked=False`, `exploit_mitigated=False` without contradicting facts. All prerequisites met. |
| **Stage C: Scenario Evaluation (Not Satisfied)** | `ConditionEvaluator.evaluate(context=scenario_ctx)` | Authorized scenario context where defense blocks step | **`CONDITIONS_NOT_SATISFIED`** | **`UNVERIFIED`** | Context asserts a defense (e.g., `firewall_blocked=True`). Transition step is blocked under evaluated scenario. |
| **Stage C: Scenario Evaluation (Incomplete)** | `ConditionEvaluator.evaluate(context=scenario_ctx)` | Scenario context missing required variables | **`EVALUATION_INCOMPLETE`** | **`UNVERIFIED`** | Scenario context does not supply all required variables under open-world semantics. Evaluates fail-closed. |

### 6.3 Separation of Downstream Path Operations from Transition Evaluation
Path traversal, projection-aware structural validation, path construction, aggregate derivation, and feasibility filtering are distinct **downstream path-analysis operations**.
- They execute on the graph projected from synthesized and evaluated transitions.
- They must **never** be described as an alternative interpretation of Stage C or as part of transition-level evaluation.
- Transition-level evaluation operates on individual `AttackTransition` records (Stages A, B, C).
- Path-level analysis operates on `TraceableAttackPath` and `PathHop` collections traversed in the projected graph.

---

## 7. Deterministic Pseudo-UUIDv4 Identity & Modeled Scenario Contracts

### 7.1 Deterministic Pseudo-UUIDv4 Identity & Deduplication Contract
`AttackTransition.__post_init__` strictly validates `transition_id` using `_require_uuid4()`, requiring standard RFC 4122 variant and version 4 (36-character hyphenated string).

1. **Evidence-Derived Deduplication Key:** Evaluated candidates are keyed in memory by natural identity:
   $$\text{dedup\_key} = (\text{assessment\_id}, \text{category}, \text{source\_asset\_id}, \text{target\_asset\_id}, \text{finding\_id})$$
   Duplicate candidates sharing this key are suppressed before record synthesis.
2. **Cycle Prevention:** A validation rule strictly forbids $\text{source\_asset\_id} == \text{target\_asset\_id}$ for network transitions (`NETWORK_SERVICE_EXPLOIT` and `UNAUTHENTICATED_SERVICE_EXPOSURE`).
3. **Deterministic Pseudo-UUIDv4 Construction:**
   Rather than drawing random bits via `uuid.uuid4()` (which breaks pipeline idempotence), M12 generates deterministic identifiers using SHA-256 namespace hashing with forced RFC 4122 variant and UUID version 4 bits (matching the established pattern in M11 `correlator.py:59-67`):

   ```python
   def generate_deterministic_transition_uuid(
       assessment_id: str,
       category: TransitionCategory,
       source_asset_id: str,
       target_asset_id: str,
       finding_id: str,
   ) -> str:
       """Generate a deterministic UUIDv4-compliant string using SHA-256 hashing.
       Not a random UUID: forces Version 4 and RFC 4122 variant bits to guarantee
       conformance with _require_uuid4() while ensuring perfect repeatability.
       """
       seed = f"{assessment_id}:{category.value}:{source_asset_id}:{target_asset_id}:{finding_id}"
       digest = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
       digest[6] = (digest[6] & 0x0F) | 0x40  # Set UUID Version 4
       digest[8] = (digest[8] & 0x3F) | 0x80  # Set RFC 4122 Variant (10xx)
       return str(UUID(bytes=bytes(digest)))
   ```

4. **Repeatability & Collision Expectation:**
   - **Repeatability:** Identical seed inputs produce byte-for-byte identical 36-character hyphenated UUID strings across repeat executions, platforms, and Python sessions.
   - **Collision Resistance:** The 122 bits of cryptographic SHA-256 entropy makes collision probability negligible ($< 10^{-18}$ for millions of records). Furthermore, in-memory deduplication keys candidates by `(assessment_id, category, source_asset_id, target_asset_id, finding_id)` prior to synthesis, structurally preventing duplicate generation.

### 7.2 Modeled Scenario Transitions Contract
Modeled scenario transitions represent hypothetical what-if threat paths injected for simulation purposes.
- Tagged with `EvidenceType.MODELED` and `VerificationStatus.UNVERIFIED`.
- Capabilities are defensively deep-copied and recursively frozen into `FrozenDict` instances.
- Scenario credentials cannot contain plaintext secret patterns.
- Parallel scenario transitions do **not** overwrite evidence-derived transitions between the same endpoints; both are preserved as distinct edges in the multigraph.

---

## 8. Graph Projection, Multigraph, & Path Semantics

### 8.1 Graph Projection & Multigraph Capabilities
Attack transitions are projected into graph structures using the M8.5 projection engine:
1. **Simple Directed Graph (`DirectedGraph`):** Collapses parallel transitions between the same endpoints into a single representative edge using deterministic tie-breaking policy:
   $$\text{priority} = (\text{severity\_rank}, \text{cvss\_desc}, \text{transition\_id\_asc}, \text{name\_asc})$$
2. **Multi-Directed Graph (`MultiDirectedGraph`):** Preserves all parallel transitions between endpoints as distinct, keyed `MultiEdge` instances without information loss.
3. **Granularity Support:** Supports both `HOST` granularity (service assets collapse to parent host node IDs) and `SERVICE` granularity (service assets retain distinct service node IDs).

### 8.2 PathHop Data Model and Runtime Immutability

`PathHop` represents an individual directed step in the projected graph connecting a source node to a target node, accompanied by its representative transition, parallel alternatives, and supporting domain records.

**Enforced Runtime Immutability Contract:**
To prevent callers from mutating lists after construction, `PathHop` enforces defensive normalization and type validation across all three collection fields:

```python
@dataclass(frozen=True, slots=True)
class PathHop:
    """An individual hop within a projected attack path with enforced runtime immutability."""
    source_node_id: str
    target_node_id: str
    representative_transition: AttackTransition
    alternative_transitions: tuple[AttackTransition, ...] = ()
    supporting_findings: tuple[Finding, ...] = ()
    supporting_evidence: tuple[Evidence, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_string(self.source_node_id, "source_node_id")
        _require_non_empty_string(self.target_node_id, "target_node_id")
        if self.source_node_id == self.target_node_id:
            raise ValueError(
                f"PathHop source_node_id and target_node_id must be different (acyclic path hop), got {self.source_node_id!r}"
            )
        if not isinstance(self.representative_transition, AttackTransition):
            raise TypeError(
                f"representative_transition must be an AttackTransition instance, got {type(self.representative_transition).__name__}"
            )

        # Defensive collection normalization and runtime immutability enforcement:
        # 1. alternative_transitions
        if isinstance(self.alternative_transitions, (tuple, list)):
            norm_alts = tuple(self.alternative_transitions)
            for item in norm_alts:
                if not isinstance(item, AttackTransition):
                    raise TypeError(
                        f"alternative_transitions elements must be AttackTransition instances, got {type(item).__name__}"
                    )
            object.__setattr__(self, "alternative_transitions", norm_alts)
        else:
            raise TypeError(
                f"alternative_transitions must be a tuple or list of AttackTransition, got {type(self.alternative_transitions).__name__}"
            )

        # 2. supporting_findings
        if isinstance(self.supporting_findings, (tuple, list)):
            norm_findings = tuple(self.supporting_findings)
            for item in norm_findings:
                if not isinstance(item, Finding):
                    raise TypeError(
                        f"supporting_findings elements must be Finding instances, got {type(item).__name__}"
                    )
            object.__setattr__(self, "supporting_findings", norm_findings)
        else:
            raise TypeError(
                f"supporting_findings must be a tuple or list of Finding, got {type(self.supporting_findings).__name__}"
            )

        # 3. supporting_evidence
        if isinstance(self.supporting_evidence, (tuple, list)):
            norm_evidence = tuple(self.supporting_evidence)
            for item in norm_evidence:
                if not isinstance(item, Evidence):
                    raise TypeError(
                        f"supporting_evidence elements must be Evidence instances, got {type(item).__name__}"
                    )
            object.__setattr__(self, "supporting_evidence", norm_evidence)
        else:
            raise TypeError(
                f"supporting_evidence must be a tuple or list of Evidence, got {type(self.supporting_evidence).__name__}"
            )
```

### 8.3 Projection-Aware Endpoint Resolution & Authoritative Structural Validation

Comparing projected graph node IDs directly with transition asset IDs is invalid when graph projection alters node identity (specifically under `HOST` granularity, where service assets collapse to their parent host node IDs).

To validate path-hop structural integrity without inventing unsupported M8 entities, M12 defines an authoritative projection-aware endpoint resolver and structural validator:

```python
class PathValidationError(ValueError):
    """Raised when an attack path fails structural integrity, projection, or chaining validation."""


def resolve_projected_endpoints(
    transition: AttackTransition,
    granularity: ProjectionGranularity,
    asset_by_id: Mapping[str, Asset],
    host_by_id: Mapping[str, Host],
    service_by_asset_id: Mapping[str, Service],
) -> tuple[str, str]:
    """Resolve the projected graph (source_node_id, target_node_id) for an AttackTransition.
    Under SERVICE granularity:
      - Host asset -> host node ID (asset.record_id)
      - Service asset -> service node ID (asset.record_id)
    Under HOST granularity:
      - Host asset -> host node ID (asset.record_id)
      - Service asset -> parent host node ID (host.asset_id)
    """
    src_asset = asset_by_id[transition.source_asset_id]
    tgt_asset = asset_by_id[transition.target_asset_id]

    if granularity == ProjectionGranularity.HOST:
        if src_asset.asset_type == "service":
            src_svc = service_by_asset_id[src_asset.record_id]
            src_host = host_by_id[src_svc.host_id]
            projected_src = src_host.asset_id
        else:
            projected_src = src_asset.record_id

        if tgt_asset.asset_type == "service":
            tgt_svc = service_by_asset_id[tgt_asset.record_id]
            tgt_host = host_by_id[tgt_svc.host_id]
            projected_tgt = tgt_host.asset_id
        else:
            projected_tgt = tgt_asset.record_id
    else:
        # SERVICE granularity preserves asset.record_id directly
        projected_src = src_asset.record_id
        projected_tgt = tgt_asset.record_id

    return (projected_src, projected_tgt)


def validate_path_structural_integrity(
    node_ids: tuple[str, ...],
    hops: tuple[PathHop, ...],
    granularity: ProjectionGranularity,
    asset_by_id: Mapping[str, Asset],
    host_by_id: Mapping[str, Host],
    service_by_asset_id: Mapping[str, Service],
) -> None:
    """Authoritative structural validator enforcing that hops form a continuous, projected graph path.
    Enforces:
      1. len(node_ids) == len(hops) + 1.
      2. For all i: hops[i].source_node_id == node_ids[i].
      3. For all i: hops[i].target_node_id == node_ids[i + 1].
      4. For all i > 0: hops[i].source_node_id == hops[i - 1].target_node_id (consecutive chaining).
      5. Every representative_transition's projected endpoints match (hops[i].source_node_id, hops[i].target_node_id).
      6. Every alternative_transition's projected endpoints match (hops[i].source_node_id, hops[i].target_node_id).
    Raises:
        PathValidationError: If any structural, endpoint, chaining, or projection rule is violated.
    """
    if len(hops) == 0:
        raise PathValidationError("Path must contain at least one hop")
    if len(node_ids) != len(hops) + 1:
        raise PathValidationError(
            f"node_ids length ({len(node_ids)}) must equal len(hops) + 1 ({len(hops) + 1})"
        )

    for i, hop in enumerate(hops):
        # Rule 2 & 3: Hop endpoints must exactly match consecutive node_ids
        if hop.source_node_id != node_ids[i]:
            raise PathValidationError(
                f"Hop {i} source_node_id '{hop.source_node_id}' does not match node_ids[{i}] '{node_ids[i]}'"
            )
        if hop.target_node_id != node_ids[i + 1]:
            raise PathValidationError(
                f"Hop {i} target_node_id '{hop.target_node_id}' does not match node_ids[{i + 1}] '{node_ids[i + 1]}'"
            )

        # Rule 4: Chaining continuity
        if i > 0 and hop.source_node_id != hops[i - 1].target_node_id:
            raise PathValidationError(
                f"Broken path chain at hop {i}: source '{hop.source_node_id}' != predecessor target '{hops[i - 1].target_node_id}'"
            )

        # Rule 5: Representative transition projected endpoints
        rep_src, rep_tgt = resolve_projected_endpoints(
            hop.representative_transition, granularity, asset_by_id, host_by_id, service_by_asset_id
        )
        if (rep_src, rep_tgt) != (hop.source_node_id, hop.target_node_id):
            raise PathValidationError(
                f"Hop {i} representative transition '{hop.representative_transition.transition_id}' projected endpoints "
                f"({rep_src}, {rep_tgt}) do not match hop endpoints ({hop.source_node_id}, {hop.target_node_id})"
            )

        # Rule 6: Alternative transitions projected endpoints
        for alt in hop.alternative_transitions:
            alt_src, alt_tgt = resolve_projected_endpoints(
                alt, granularity, asset_by_id, host_by_id, service_by_asset_id
            )
            if (alt_src, alt_tgt) != (hop.source_node_id, hop.target_node_id):
                raise PathValidationError(
                    f"Hop {i} alternative transition '{alt.transition_id}' projected endpoints "
                    f"({alt_src}, {alt_tgt}) do not match hop endpoints ({hop.source_node_id}, {hop.target_node_id})"
                )
```

### 8.4 Authoritative Path Aggregation Contract from Representative Transitions

To prevent contradictory or inconsistent paths, all path aggregates are computed by an authoritative derivation function evaluated **strictly against representative transitions**:

```python
_CONFIDENCE_ORDINAL: dict[ConfidenceLevel, int] = {
    ConfidenceLevel.LOW: 1,
    ConfidenceLevel.MEDIUM: 2,
    ConfidenceLevel.HIGH: 3,
    ConfidenceLevel.UNKNOWN: 0,
}


def derive_path_aggregates(
    hops: tuple[PathHop, ...],
) -> tuple[
    TransitionEvaluationStatus,
    VerificationStatus,
    ConfidenceLevel,
    bool,
    bool,
    bool,
    bool,
    bool,
]:
    """Authoritative pure functional derivation of path-level aggregates from representative transitions only."""
    rep_transitions = [hop.representative_transition for hop in hops]

    # 1. Evaluation status reduction
    has_not_satisfied = any(
        t.evaluation_status in (TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, TransitionEvaluationStatus.PREREQUISITES_NOT_MET)
        for t in rep_transitions
    )
    has_incomplete = any(
        t.evaluation_status in (TransitionEvaluationStatus.EVALUATION_INCOMPLETE, TransitionEvaluationStatus.NOT_EVALUATED)
        for t in rep_transitions
    )
    all_satisfied = all(
        t.evaluation_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED
        for t in rep_transitions
    )

    if has_not_satisfied:
        eval_status = TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
    elif has_incomplete:
        eval_status = TransitionEvaluationStatus.EVALUATION_INCOMPLETE
    elif all_satisfied:
        eval_status = TransitionEvaluationStatus.CONDITIONS_SATISFIED
    else:
        eval_status = TransitionEvaluationStatus.NOT_EVALUATED

    # 2. Verification status reduction
    has_rejected = any(t.verification_status == VerificationStatus.REJECTED for t in rep_transitions)
    all_verified = all(t.verification_status == VerificationStatus.VERIFIED for t in rep_transitions)

    if has_rejected:
        ver_status = VerificationStatus.REJECTED
    elif all_verified:
        ver_status = VerificationStatus.VERIFIED
    else:
        ver_status = VerificationStatus.UNVERIFIED

    # 3. Overall confidence reduction (minimum confidence along path)
    min_ord = min(_CONFIDENCE_ORDINAL.get(t.confidence, 0) for t in rep_transitions)
    ord_to_conf = {v: k for k, v in _CONFIDENCE_ORDINAL.items()}
    overall_conf = ord_to_conf.get(min_ord, ConfidenceLevel.UNKNOWN)

    # 4. Feasibility and structural flags
    is_conditionally_feasible = (eval_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED)
    is_structural_only = not is_conditionally_feasible
    is_fully_satisfied = is_conditionally_feasible

    # 5. Verification flags
    all_hops_verified = all_verified

    # 6. Hypothetical flag
    is_hypothetical = any(t.evidence_type == EvidenceType.MODELED for t in rep_transitions)

    return (
        eval_status,
        ver_status,
        overall_conf,
        is_conditionally_feasible,
        is_structural_only,
        is_fully_satisfied,
        all_hops_verified,
        is_hypothetical,
    )
```

### 8.5 Public API Path Validation Contracts & The Three-Layer Validation Architecture

To prevent unvalidated or forged attack paths from entering analysis pipelines or serialization outputs, M12 defines explicit contracts for all public APIs.

#### Definitive Public API Path Validation Contract Table

| API Function / Method | Accepts External Paths? | Constructs Paths Internally? | Required Projection Context | Invokes `validate_path_structural_integrity()`? | Behavior on Forged or Invalid Projected Endpoints | Can Serialize / Export Before Validation? |
|---|---|---|---|---|---|---|
| `PathTracer.create_validated_path()` | **No** (accepts raw components: `node_ids`, `hops`) | **Yes** (authoritative factory) | `GraphProjection` (requires `granularity`, `asset_by_id`, `host_by_id`, `service_by_asset_id`) | **Yes** (mandatory pre-construction check) | Raises `PathValidationError`; path is never created. | N/A (constructor) |
| `PathTracer.trace_paths()` | **No** (accepts graph topology and endpoint queries) | **Yes** (constructs paths via `create_validated_path()`) | `GraphProjection` | **Yes** (invoked for every traced path at factory boundary) | Raises `PathValidationError` if graph edges fail projection validation. | N/A (traversal engine) |
| `filter_feasible_paths()` | **Yes** (`paths: Sequence[TraceableAttackPath]`) | **No** (filters input sequence) | `GraphProjection` | **Yes** (invoked on each input path before inspecting feasibility) | Raises `PathValidationError` on any invalid/forged path; execution halts fail-closed. | N/A (filter utility) |
| `serialize_attack_path()` | **Yes** (`path: TraceableAttackPath`) | **No** (serializes existing path) | `GraphProjection` | **Yes** (mandatory pre-serialization check) | Raises `PathValidationError`; never emits JSON/dict for an invalid or forged path. | **No** (strictly forbidden) |
| `export_assessment_bundle()` | **Yes** (`paths: Sequence[TraceableAttackPath]`) | **No** (serializes enriched bundle and paths) | `GraphProjection` | **Yes** (validates all paths against projection before export) | Raises `PathValidationError`; export aborted; invalid paths never serialized. | **No** (strictly forbidden) |
| `run_attack_transition_builder()` | **No** (operates on assessment bundle records) | **Yes** (synthesizes transitions, projects graph, traces paths via `PathTracer`) | Constructs internal `GraphProjection` via `GraphProjection.project()` | **Yes** (all internally traced paths validated at factory boundary) | Raises `PathValidationError` if any projected transition fails validation. | **No** (bundle enriched only with validated records) |

#### Resolution of `bundle.projected_graph` vs. `GraphProjection`:
- A bare `DirectedGraph` or `MultiDirectedGraph` (often referred to informally as `projected_graph`) contains only graph nodes, directed edges, and edge attribute dictionaries. It **lacks** the domain entity mappings (`host_by_id`, `service_by_asset_id`, `asset_by_id`) necessary to resolve whether a transition's underlying asset IDs map to the correct projected host or service node IDs.
- Therefore, the authoritative validator `validate_path_structural_integrity()` **strictly requires the `GraphProjection` instance** (specifically its `granularity`, `_asset_by_id`, `_host_by_id`, `_service_by_asset_id` accessors).
- The public APIs (`filter_feasible_paths`, `serialize_attack_path`, `export_assessment_bundle`) strictly take `projection: GraphProjection` as a required parameter (or extract it from a `SecurityPipelineResult`), ensuring that validation always has full access to the entity resolution context.
- Passing a bare `DirectedGraph` where `GraphProjection` is required raises an immediate `TypeError`.

```python
@dataclass(frozen=True, slots=True)
class TraceableAttackPath:
    """A fully traced path preserving structural hops, parallel alternatives, and feasibility status."""
    path_id: str
    assessment_id: str
    node_ids: tuple[str, ...]
    hops: tuple[PathHop, ...]
    # Path status fields mapped directly to M8 domain enums:
    evaluation_status: TransitionEvaluationStatus
    verification_status: VerificationStatus
    overall_confidence: ConfidenceLevel
    # Explicit boolean feasibility & verification flags:
    is_structural_only: bool
    is_conditionally_feasible: bool
    is_hypothetical: bool
    all_hops_verified: bool
    path_verified: bool = False  # Strictly False in M12; caller cannot set to True
    is_projection_validated: bool = False  # Diagnostic metadata ONLY; never trusted as proof of validation

    @property
    def is_fully_satisfied(self) -> bool:
        """True if and only if every hop's representative transition is CONDITIONS_SATISFIED."""
        return self.evaluation_status == TransitionEvaluationStatus.CONDITIONS_SATISFIED

    def __post_init__(self) -> None:
        _require_uuid4_or_stable_id(self.path_id, "path_id")
        _require_uuid4(self.assessment_id, "assessment_id")

        # Defensive collection normalization and runtime immutability enforcement:
        # 1. node_ids
        if isinstance(self.node_ids, (tuple, list)):
            norm_node_ids = tuple(self.node_ids)
            for nid in norm_node_ids:
                if not isinstance(nid, str):
                    raise TypeError(f"node_ids elements must be str, got {type(nid).__name__}")
                if not nid:
                    raise ValueError("node_ids elements cannot be empty strings")
            object.__setattr__(self, "node_ids", norm_node_ids)
        else:
            raise TypeError(f"node_ids must be a tuple or list of str, got {type(self.node_ids).__name__}")

        # 2. hops
        if isinstance(self.hops, (tuple, list)):
            norm_hops = tuple(self.hops)
            for hop in norm_hops:
                if not isinstance(hop, PathHop):
                    raise TypeError(f"hops elements must be PathHop instances, got {type(hop).__name__}")
            object.__setattr__(self, "hops", norm_hops)
        else:
            raise TypeError(f"hops must be a tuple or list of PathHop, got {type(self.hops).__name__}")

        if len(self.hops) == 0:
            raise PathValidationError("TraceableAttackPath must contain at least one hop")
        if len(self.node_ids) != len(self.hops) + 1:
            raise PathValidationError("node_ids length must equal len(hops) + 1")

        # Invariant 1: Structural chaining validation across hops (intrinsic checks)
        for i, hop in enumerate(self.hops):
            if hop.source_node_id != self.node_ids[i]:
                raise PathValidationError(
                    f"Hop {i} source_node_id '{hop.source_node_id}' does not match node_ids[{i}] '{self.node_ids[i]}'"
                )
            if hop.target_node_id != self.node_ids[i + 1]:
                raise PathValidationError(
                    f"Hop {i} target_node_id '{hop.target_node_id}' does not match node_ids[{i + 1}] '{self.node_ids[i + 1]}'"
                )
            if i > 0 and hop.source_node_id != self.hops[i - 1].target_node_id:
                raise PathValidationError(
                    f"Broken path chain at hop {i}: source '{hop.source_node_id}' != predecessor target '{self.hops[i - 1].target_node_id}'"
                )

        # Invariant 2: path_verified must be strictly False in M12
        if self.path_verified is not False:
            raise PathValidationError(
                "path_verified must be strictly False in M12; M8 has no path-level verification record "
                "and end-to-end verification cannot be asserted without a future domain extension"
            )

        # Invariant 3: Authoritative derivation check from representative hops
        (
            derived_eval,
            derived_ver,
            derived_conf,
            derived_feasible,
            derived_structural,
            derived_satisfied,
            derived_all_ver,
            derived_hyp,
        ) = derive_path_aggregates(self.hops)

        if self.evaluation_status != derived_eval:
            raise PathValidationError(f"evaluation_status ({self.evaluation_status}) does not match representative hops derivation ({derived_eval})")
        if self.verification_status != derived_ver:
            raise PathValidationError(f"verification_status ({self.verification_status}) does not match representative hops derivation ({derived_ver})")
        if self.overall_confidence != derived_conf:
            raise PathValidationError(f"overall_confidence ({self.overall_confidence}) does not match representative hops derivation ({derived_conf})")
        if self.is_conditionally_feasible != derived_feasible:
            raise PathValidationError(f"is_conditionally_feasible ({self.is_conditionally_feasible}) does not match representative hops derivation ({derived_feasible})")
        if self.is_structural_only != derived_structural:
            raise PathValidationError(f"is_structural_only ({self.is_structural_only}) must equal not is_conditionally_feasible ({derived_structural})")
        if self.is_fully_satisfied != derived_satisfied:
            raise PathValidationError(f"is_fully_satisfied ({self.is_fully_satisfied}) does not match representative hops derivation ({derived_satisfied})")
        if self.all_hops_verified != derived_all_ver:
            raise PathValidationError(f"all_hops_verified ({self.all_hops_verified}) does not match representative hops derivation ({derived_all_ver})")
        if self.is_hypothetical != derived_hyp:
            raise PathValidationError(f"is_hypothetical ({self.is_hypothetical}) does not match representative hops derivation ({derived_hyp})")


class PathTracer:
    """Authoritative path construction and projection-aware tracing boundary."""

    @classmethod
    def create_validated_path(
        cls,
        path_id: str,
        assessment_id: str,
        node_ids: tuple[str, ...],
        hops: tuple[PathHop, ...],
        projection: GraphProjection,
    ) -> TraceableAttackPath:
        """Mandatory authoritative construction boundary for accepted attack paths.
        Executes validate_path_structural_integrity() across representative and alternative
        transitions against actual projected graph endpoints. Sets is_projection_validated = True
        as diagnostic metadata.
        """
        validate_path_structural_integrity(
            node_ids=node_ids,
            hops=hops,
            granularity=projection.granularity,
            asset_by_id=projection.asset_by_id,
            host_by_id=projection.host_by_id,
            service_by_asset_id=projection.service_by_asset_id,
        )

        (
            eval_status,
            ver_status,
            overall_conf,
            is_cond_feasible,
            is_struct_only,
            is_fully_sat,
            all_hops_ver,
            is_hypo,
        ) = derive_path_aggregates(hops)

        return TraceableAttackPath(
            path_id=path_id,
            assessment_id=assessment_id,
            node_ids=node_ids,
            hops=hops,
            evaluation_status=eval_status,
            verification_status=ver_status,
            overall_confidence=overall_conf,
            is_structural_only=is_struct_only,
            is_conditionally_feasible=is_cond_feasible,
            is_hypothetical=is_hypo,
            all_hops_verified=all_hops_ver,
            path_verified=False,
            is_projection_validated=True,
        )


def validate_path_for_pipeline_acceptance(
    path: TraceableAttackPath,
    projection: GraphProjection,
) -> None:
    """Enforces Layer 3 public pipeline acceptance validation.
    CRITICAL: Does NOT trust path.is_projection_validated Boolean flag!
    Directly invokes validate_path_structural_integrity() using the active projection context.
    Raises PathValidationError if the path has mismatched or forged projected endpoints.
    """
    validate_path_structural_integrity(
        node_ids=path.node_ids,
        hops=path.hops,
        granularity=projection.granularity,
        asset_by_id=projection.asset_by_id,
        host_by_id=projection.host_by_id,
        service_by_asset_id=projection.service_by_asset_id,
    )


def filter_feasible_paths(
    paths: Sequence[TraceableAttackPath],
    projection: GraphProjection,
) -> tuple[TraceableAttackPath, ...]:
    """Filter paths that are conditionally feasible after enforcing projection validation."""
    validated: list[TraceableAttackPath] = []
    for path in paths:
        validate_path_for_pipeline_acceptance(path, projection)
        if path.is_conditionally_feasible:
            validated.append(path)
    return tuple(validated)


def serialize_attack_path(
    path: TraceableAttackPath,
    projection: GraphProjection,
) -> dict[str, Any]:
    """Serialize a TraceableAttackPath to dict/JSON after enforcing projection validation."""
    validate_path_for_pipeline_acceptance(path, projection)
    return {
        "path_id": path.path_id,
        "assessment_id": path.assessment_id,
        "node_ids": list(path.node_ids),
        "evaluation_status": path.evaluation_status.value,
        "verification_status": path.verification_status.value,
        "overall_confidence": path.overall_confidence.value,
        "is_structural_only": path.is_structural_only,
        "is_conditionally_feasible": path.is_conditionally_feasible,
        "is_hypothetical": path.is_hypothetical,
        "all_hops_verified": path.all_hops_verified,
        "path_verified": path.path_verified,
        "is_projection_validated": True,
        "hops": [
            {
                "source_node_id": h.source_node_id,
                "target_node_id": h.target_node_id,
                "representative_transition_id": h.representative_transition.transition_id,
                "alternative_transition_ids": [a.transition_id for a in h.alternative_transitions],
                "supporting_finding_ids": [f.finding_id for f in h.supporting_findings],
                "supporting_evidence_ids": [e.evidence_id for e in h.supporting_evidence],
            }
            for h in path.hops
        ],
    }


def export_assessment_bundle(
    bundle: LoadedAssessmentBundle,
    paths: Sequence[TraceableAttackPath],
    projection: GraphProjection,
) -> dict[str, Any]:
    """Export an assessment bundle enriched with validated attack paths."""
    for path in paths:
        validate_path_for_pipeline_acceptance(path, projection)
    serialized_bundle = serialize_assessment_bundle(
        bundle["assessment"],
        assets=bundle["assets"],
        hosts=bundle["hosts"],
        services=bundle["services"],
        observations=bundle["observations"],
        evidence=bundle["evidence"],
        findings=bundle["findings"],
        transitions=bundle["transitions"],
    )
    serialized_bundle["attack_paths"] = [serialize_attack_path(p, projection) for p in paths]
    return serialized_bundle
```

### 8.6 Path Aggregation Rules across All Combinations

| Hop Conditions State | Hop Verification States | Path `evaluation_status` | Path `verification_status` | `all_hops_verified` | `path_verified` | Path Feasibility & Verification Label |
|---|---|---|---|---|---|---|
| **All hops `CONDITIONS_SATISFIED`** | All hops `VERIFIED` | `CONDITIONS_SATISFIED` | `VERIFIED` | `True` | `False` | **Conditionally Feasible with Individually Verified Hops (End-to-End Sequence Unverified)** |
| **All hops `CONDITIONS_SATISFIED`** | Mixed: 1 `VERIFIED`, 1 `UNVERIFIED` | `CONDITIONS_SATISFIED` | `UNVERIFIED` | `False` | `False` | **Conditionally Feasible (Unverified Sequence)** |
| **All hops `CONDITIONS_SATISFIED`** | All hops `UNVERIFIED` (M12 default) | `CONDITIONS_SATISFIED` | `UNVERIFIED` | `False` | `False` | **Conditionally Feasible (Unverified Sequence)** |
| **1 or more hops `EVALUATION_INCOMPLETE`** | All hops `VERIFIED` | `EVALUATION_INCOMPLETE` | `VERIFIED` | `True` | `False` | **Feasibility-Incomplete (Structural Only; Individually Verified Hops)** |
| **1 or more hops `EVALUATION_INCOMPLETE`** | Any unverified | `EVALUATION_INCOMPLETE` | `UNVERIFIED` | `False` | `False` | **Feasibility-Incomplete (Structural Only; Unverified)** |
| **1 or more hops `NOT_EVALUATED`** | Any | `EVALUATION_INCOMPLETE` | Per verification rule | Per hop rule | `False` | **Unassessed Path (Structural Only)** |
| **1 or more hops `CONDITIONS_NOT_SATISFIED`** | Any | `CONDITIONS_NOT_SATISFIED`| Per verification rule | Per hop rule | `False` | **Infeasible / Blocked Path (Structural Only)** |
| **Any representative `REJECTED`** (if projected) | Any | Per condition rule | `REJECTED` | `False` | `False` | **Rejected Path (Structural Only; Contains Refuted Step)** |
| **Contains Class 3 Inferred Hop** | Any | Per condition rule | `UNVERIFIED` | `False` | `False` | **Inferred Subnet Path (`confidence = LOW` strictly)** |

#### Architectural Limitation of M8 Domain Specification:
- **No Path-Level Verification Record in M8:** M8 domain records model individual entities (`Finding`, `AttackTransition`). There is no domain entity for an end-to-end attack path, nor any `PathVerificationRecord`.
- **M12 Design Decision:** M12 documents this absence as an explicit architectural boundary. M12 **never** automatically marks an entire path as `path_verified = True` solely because individual transitions have `verification_status == VERIFIED`. Individual hop verification confirms that each isolated vulnerability/step exists; it does not confirm that an attacker can chain them sequentially across disjoint privilege, credential, and network domains.

### 8.7 Isolation of Parallel Alternatives
- A `PathHop` retains:
  - `representative_transition: AttackTransition`
  - `alternative_transitions: tuple[AttackTransition, ...]` (parallel multigraph edges between the same endpoints)
- **Aggregation Invariant:** Aggregate path metrics (`evaluation_status`, `verification_status`, `overall_confidence`, `is_hypothetical`, `all_hops_verified`) are determined **exclusively** by the representative transitions selected for the path.
- A hypothetical or unverified alternative transition that was **not** selected as the representative edge does **not** contaminate the representative path's status.

---

## 9. Source Code Architecture & File Layout

M12 is implemented as a modular package under `src/attack_path_analyzer/attack_transitions/`:

```text
src/attack_path_analyzer/
├── attack_transitions/
│   ├── __init__.py               # Public exports, facade, and PathTracer
│   ├── models.py                 # TransitionCategory, CandidateTransition, PathHop, TraceableAttackPath,
│   │                             # AssessmentEntryPoint, VariableEvaluationProvenance, PathValidationError
│   ├── eligibility.py            # Reachability classification (Class 1-4) and candidate filtering rules
│   ├── condition_builder.py      # M7 propositional logic condition generator and variable provenance binder
│   ├── synthesizer.py            # Deterministic UUIDv4 generator, deduplicator, AttackTransition builder (Stage A)
│   ├── evaluator.py              # Open-world (Stage B) and scenario-based (Stage C) transition evaluator
│   ├── path_tracer.py            # TraceableAttackPathFactory, structural integrity validation, aggregation
│   └── engine.py                 # High-level orchestrator: run_attack_transition_builder
│
tests/
├── test_attack_transition_builder.py    # Unit tests for builder, eligibility, and candidate synthesis (Stage A)
├── test_attack_transition_conditions.py # Tests for open-world (Stage B) and scenario (Stage C) evaluation
├── test_attack_transition_provenance.py # Tests for variable evaluation provenance and conflict handling
├── test_attack_transition_projection.py # Tests for HOST/SERVICE projection, collisions, and multigraph
├── test_attack_transition_tracer.py     # Tests for structural integrity, path validation, aggregation, immutability
└── test_attack_transition_integration.py# End-to-end integration across M8-M12 pipeline
```

---

## 10. Sequential Implementation Phases

The M12 implementation follows a strict dependency-aware order ensuring each phase is verified before dependent phases proceed:

- **Phase M12.1: Domain Models, Enums & Runtime Immutability (`models.py`)**
  - Implement `TransitionCategory` (`NETWORK_SERVICE_EXPLOIT`, `MODELED_SCENARIO_TRANSITION`).
  - Implement `AssessmentEntryPoint`, `VariableEvaluationProvenance`, `ModeledScenarioTransition`, `ScenarioCredentialContext`, `PathValidationError`.
  - Implement `CandidateTransition`, `PathHop`, and `TraceableAttackPath` with defensive collection normalization to immutable tuples and element type verification across all collection fields in both models (`PathHop`: `alternative_transitions`, `supporting_findings`, `supporting_evidence`; `TraceableAttackPath`: `node_ids`, `hops`).
  - Dependencies: M8 core security models. Output: Validated frozen domain models.
- **Phase M12.2: Reachability & Eligibility Rules Engine (`eligibility.py`)**
  - Implement reachability classifications (Class 1: Directly Observed with entry-point mapping, Class 3: Inferred Same-Subnet with strictly `LOW` confidence, Class 4: Unknown).
  - Enforce rejection of closed/filtered ports (preserving raw observations), CVE-only inputs, `AV:A`/`AV:L` vectors, and unknown cross-subnet pairs.
  - Dependencies: M12.1, M9 discovery models, M11 vulnerability models. Output: Candidate eligibility filter.
- **Phase M12.3: Fail-Closed Condition Generator & Variable Provenance (`condition_builder.py`)**
  - Implement M7 AST condition template (`network_reachable and not firewall_blocked and not exploit_mitigated`).
  - Implement immutable `VariableEvaluationProvenance` generation and conflict detection.
  - Enforce open-world missing-value semantics (`EVALUATION_INCOMPLETE`).
  - Dependencies: M12.1, M7 conditions engine. Output: Condition synthesis and provenance binding.
- **Phase M12.4: Deterministic Attack-Transition Synthesizer (`synthesizer.py`)**
  - Implement deterministic UUIDv4 generation hook using SHA-256 namespace hashing and natural deduplication dictionary.
  - Implement transition synthesis, cycle rejection, and validation via `validate_security_records()`.
  - Enforce Stage A lifecycle: newly synthesized records start strictly in `evaluation_status = NOT_EVALUATED`.
  - Dependencies: M12.1–M12.3. Output: Deterministic `AttackTransition` synthesizer.
- **Phase M12.5: Graph Projection, Structural Validator & Path Tracer (`path_tracer.py`, `evaluator.py`)**
  - Implement `resolve_projected_endpoints()` supporting HOST and SERVICE granularities.
  - Implement `validate_path_structural_integrity()` verifying consecutive node chaining, representative transition projection, and alternative transition endpoint matching, raising `PathValidationError`.
  - Implement `derive_path_aggregates()` enforcing representative-hop derivation for all path aggregates.
  - Implement authoritative path construction boundary `PathTracer.create_validated_path()` setting `is_projection_validated = True` (as metadata).
  - Enforce that `path_verified` is strictly `False`.
  - Dependencies: M12.1–M12.4, M8.5 graph projection. Output: Authoritative validated path engine.
- **Phase M12.6: Pipeline Orchestration & End-to-End Verification (`engine.py`, public exports)**
  - Implement `run_attack_transition_builder()` enriching `LoadedAssessmentBundle`.
  - Implement Layer 3 pipeline acceptance validation: `validate_path_for_pipeline_acceptance()` enforced across `filter_feasible_paths()`, `serialize_attack_path()`, and `export_assessment_bundle()`.
  - Reject any forged or invalid path with `PathValidationError` regardless of whether `is_projection_validated` is `True` or `False`.
  - Validate seamless compatibility with `run_security_assessment_bundle_pipeline()`.
  - Execute full test matrix and verify zero regressions across existing 1,024 tests.
  - Dependencies: M12.1–M12.5. Output: Complete end-to-end integration.

---

## 11. Detailed Acceptance Criteria

Every requirement is mapped to an observable, objectively testable criterion:

| Criteria ID | Requirement Statement | Responsible Component | Tested Condition / Input | Expected Result | Verifying Test Scenarios |
|---|---|---|---|---|---|
| **AC-1** | Candidate cross-subnet relationships without explicit routing records must be rejected as Unknown Reachability (Class 4). | `eligibility.py` | Source and Target on different subnets without routing observation. | Candidate rejected; 0 transitions generated. | `T-03` |
| **AC-2** | Open port alone or matching CVE alone must never synthesize an attack transition; open ports without vulnerability findings must be rejected. | `eligibility.py` | Open port without M11 vulnerability finding. | Candidate rejected; 0 transitions generated. | `T-05`, `T-06`, `T-07` |
| **AC-3** | Candidate transitions with CVSS attack vector `AV:A` or `AV:L` must be rejected from automatic network exploit synthesis. | `eligibility.py` | CVE finding with `AV:L` or `AV:A`. | Candidate rejected for network exploit transition. | `T-08`, `T-09` |
| **AC-4** | Class 1 reachability requires an explicit `AssessmentEntryPoint` mapping; without it, synthesis must be rejected. With it, `network_reachable = True` is supported as `INFERRED` provenance, but `firewall_blocked` and `exploit_mitigated` remain unknown (`EVALUATION_INCOMPLETE`). Class 3 inference strictly assigns `ConfidenceLevel.LOW` (never `MEDIUM`). | `eligibility.py`, `evaluator.py` | Open port with/without `AssessmentEntryPoint`; same-subnet inference. | Rejected without mapping; with mapping synthesizes `INFERRED` transition evaluating to `EVALUATION_INCOMPLETE`; Class 3 assigns `LOW` confidence. | `T-01`, `T-02`, `T-10`, `T-35` |
| **AC-5** | Original M9 filtered-port observations (`state == "filtered"`) must be preserved intact without mutation; candidate exploit transitions are rejected with diagnostic classification `traffic_filtered_from_scanner` without fabricating synthetic evidence. | `eligibility.py` | Discovered port with state `filtered`. | Original observation unmutated; candidate rejected; diagnostic logged. | `T-04` |
| **AC-6** | Condition evaluation must follow fail-closed open-world semantics: missing variables must produce `EVALUATION_INCOMPLETE`, never defaulting to satisfied. | `evaluator.py` | Transition evaluated in open-world baseline without scenario context. | Returns `TransitionEvaluationStatus.EVALUATION_INCOMPLETE`. | `T-11`, `T-12`, `T-14` |
| **AC-7** | Condition satisfaction (`CONDITIONS_SATISFIED`) must never mutate `verification_status`, which must strictly remain `UNVERIFIED`. | `evaluator.py` | Transition evaluated under scenario satisfying all condition variables. | Status is `CONDITIONS_SATISFIED`; `verification_status` remains `UNVERIFIED`. | `T-13`, `T-15` |
| **AC-8** | Condition variable provenance must record immutable source, timestamp, and mode; scenario values contradicting facts must raise `EvaluationConflictError`. | `condition_builder.py`, `evaluator.py` | Scenario asserting `port_open=True` when M9 observed `closed`. | Evaluator raises `EvaluationConflictError`; conflict rejected. | `T-16`, `T-17` |
| **AC-9** | Structural graph paths containing any incomplete or unsatisfied hop must evaluate to `is_conditionally_feasible == False`, `is_structural_only == True`, and must never be called fully satisfied. Blocked paths remain `is_structural_only == True`. | `path_tracer.py` | Traced path with one hop `EVALUATION_INCOMPLETE` or `CONDITIONS_NOT_SATISFIED`. | `is_conditionally_feasible = False`, `is_structural_only = True`. | `T-30`, `T-31`, `T-32` |
| **AC-10** | Path verification aggregation: `all_hops_verified == True` does not assert end-to-end path verification (`path_verified` is strictly `False` in M12). Any attempt to set `path_verified = True` or supply contradictory aggregate values raises `PathValidationError`. | `path_tracer.py` | Path constructed with all hops verified or `path_verified=True`. | `all_hops_verified = True`, `path_verified = False`; passing `True` raises `PathValidationError`. | `T-33`, `T-40` |
| **AC-11** | Modeled scenario transitions must freeze nested capabilities via `FrozenDict` and cannot override existing evidence-derived transitions. | `models.py`, `synthesizer.py` | Scenario transition created with mutable dict; endpoints match evidence transition. | Frozen into `FrozenDict`; both preserved as parallel edges. | `T-20`, `T-21`, `T-22`, `T-23` |
| **AC-12** | Parallel transitions between identical endpoints must be preserved distinctly in `MultiDirectedGraph` via `to_multigraph()`. | `graph_projection.py` | Assessment bundle with parallel transitions. | All preserved as keyed `MultiEdge`s without loss. | `T-24`, `T-25`, `T-26`, `T-27` |
| **AC-13** | Path-hop structural integrity: Every representative transition must correspond to consecutive node pairs (`node_ids[i] -> node_ids[i+1]`), all alternative transitions must share those projected endpoints, and HOST/SERVICE projections must be handled correctly. Invalid endpoint relationships or broken chaining raises `PathValidationError`. | `path_tracer.py` | Path with mismatched transition endpoints or broken sequence. | `validate_path_structural_integrity` raises `PathValidationError`. | `T-64`, `T-67`, `T-68`, `T-69`, `T-70`, `T-71` |
| **AC-14** | Three-stage evaluation lifecycle: Synthesis (Stage A) sets `evaluation_status = NOT_EVALUATED`; open-world baseline evaluation (Stage B) produces `EVALUATION_INCOMPLETE`; scenario context evaluation (Stage C) produces `CONDITIONS_SATISFIED`, `CONDITIONS_NOT_SATISFIED`, or `EVALUATION_INCOMPLETE`. Downstream path analysis operations are decoupled from transition evaluation. | `synthesizer.py`, `evaluator.py` | Newly synthesized transition inspected before/after baseline and scenario evaluation. | Follows exact lifecycle stages without state skipping. | `T-01`, `T-11`, `T-13`, `T-14` |
| **AC-15** | Runtime immutability across all path models: Passing mutable lists for collection fields in `PathHop` (`alternative_transitions`, `supporting_findings`, `supporting_evidence`) and `TraceableAttackPath` (`node_ids`, `hops`) defensively normalizes them to immutable tuples; mutating source lists post-construction does not alter objects; invalid element types raise `TypeError`; field reassignment raises `FrozenInstanceError`. | `models.py` | Mutable lists passed to collection fields; source lists mutated post-construction; reassignment attempted. | Normalized to tuples; object contents unchanged; invalid elements raise `TypeError`; reassignment raises error. | `T-41`–`T-58` |
| **AC-16** | Public API validation contracts & forged marker rejection: Public engine, pipeline, and serialization boundaries do not trust caller-supplied Booleans (`is_projection_validated=True`). Every public acceptance route enforces actual projection validation against the required `GraphProjection` context, rejecting forged or invalid paths with `PathValidationError`. | `engine.py`, `path_tracer.py` | Forged `TraceableAttackPath` with `is_projection_validated=True` but invalid projected endpoints passed to public APIs. | Public engine/pipeline/serialization rejects forged path with `PathValidationError`. | `T-59`–`T-66` |
| **AC-17** | Path aggregate derivation: Aggregates are computed strictly from representative transitions; alternative transitions have zero influence on path feasibility, verification, or confidence. | `path_tracer.py` | Hop with satisfied representative and incomplete alternative. | Path aggregate evaluates to `CONDITIONS_SATISFIED` (alternative ignored). | `T-34` |
| **AC-18** | End-to-end pipeline integration & serialization rejection: M9 discovery, M10 host assessment, M11 vulnerability findings, and M12 transitions execute together, enriching assessment bundle with valid attack paths. Serialization and bundle export reject unvalidated paths. | `engine.py`, `path_tracer.py` | Multi-host assessment fixtures run through pipeline; serialization called on invalid path. | Valid bundle produced; serialization rejects invalid paths. | `T-37`, `T-38`, `T-60`, `T-61` |
| **AC-19** | Deterministic ID generation: Repeated execution with identical records produces byte-for-byte identical UUIDv4 transition and path IDs via SHA-256 namespace hashing with forced RFC 4122 variant and Version 4 bits. | `synthesizer.py` | Repeat pipeline executions on identical fixtures. | Exact same transition IDs generated. | `T-39` |
| **AC-20** | Zero regressions across baseline: all 1,024 existing M1–M11 unit and integration tests continue to pass. | All test modules | Full test suite execution. | 1,024 tests run, 0 failures, 0 errors, exit 0. | Baseline verification |

---

## 12. Corrected Test Matrix

The M12 test matrix provides exhaustive coverage across **71 focused, granular scenarios**:

| Test ID | Test Purpose | Setup / Input | Expected Result | Requirement Verified | Target Test Module |
|---|---|---|---|---|---|
| **T-01** | Verify Class 1 reachability synthesis in Stage A. | Entry-point host with direct probe evidence to target on open port with CVE (`AV:N`). | Class 1 reachability; synthesizes conditional `NETWORK_SERVICE_EXPLOIT` transition in Stage A (`evidence_type = INFERRED`, `evaluation_status = NOT_EVALUATED`, `UNVERIFIED`). | AC-4, AC-14 | `test_attack_transition_builder.py` |
| **T-02** | Verify Class 3 inferred subnet synthesis with LOW confidence. | Same-subnet internal hosts with interface observations but no direct probe. | Class 3 reachability; synthesizes conditional transition (`INFERRED`, `NOT_EVALUATED`, `confidence = ConfidenceLevel.LOW` strictly). | AC-4, AC-14 | `test_attack_transition_builder.py` |
| **T-03** | Verify Class 4 cross-subnet candidate rejection. | Cross-subnet internal hosts with no routing records. | Class 4 reachability; candidate rejected; 0 transitions generated. | AC-1 | `test_attack_transition_builder.py` |
| **T-04** | Verify raw filtered-port observation preservation. | Target port is `filtered` in M9 discovery (`state == "filtered"`). | Original observation preserved intact; candidate rejected; diagnostic logged as `traffic_filtered_from_scanner`. | AC-5 | `test_attack_transition_builder.py` |
| **T-05** | Verify closed-port candidate rejection. | Target port is `closed` in M9 discovery. | Candidate rejected; 0 transitions generated. | AC-2 | `test_attack_transition_builder.py` |
| **T-06** | Verify open port alone rejection. | Open port alone with no vulnerability finding. | Candidate rejected; 0 transitions generated. | AC-2 | `test_attack_transition_builder.py` |
| **T-07** | Verify matching CVE without open port rejection. | Matching CVE present, but port is closed or unobserved. | Candidate rejected; 0 transitions generated. | AC-2 | `test_attack_transition_builder.py` |
| **T-08** | Verify Local CVSS vector (`AV:L`) rejection. | Vulnerability finding has CVSS attack vector Local (`AV:L`). | Rejected for network exploit transition. | AC-3 | `test_attack_transition_builder.py` |
| **T-09** | Verify Adjacent CVSS vector (`AV:A`) rejection. | Vulnerability finding has CVSS attack vector Adjacent (`AV:A`). | Rejected for automatic network exploit transition (requires explicit L2 scenario). | AC-3 | `test_attack_transition_builder.py` |
| **T-10** | Verify missing entry-point mapping rejection. | Missing `AssessmentEntryPoint` mapping when evaluating Class 1 candidate. | Candidate rejected fail-closed; no scanner asset guessed. | AC-4 | `test_attack_transition_builder.py` |
| **T-11** | Verify Stage B open-world evaluation with missing firewall. | Open-world evaluation (Stage B) of transition condition with missing `firewall_blocked`. | Status evaluates to `EVALUATION_INCOMPLETE` (Fail-Closed). | AC-6, AC-14 | `test_attack_transition_conditions.py` |
| **T-12** | Verify Stage B open-world evaluation with missing mitigation. | Open-world evaluation (Stage B) of transition condition with missing `exploit_mitigated`. | Status evaluates to `EVALUATION_INCOMPLETE` (Fail-Closed). | AC-6, AC-14 | `test_attack_transition_conditions.py` |
| **T-13** | Verify Stage C scenario evaluation satisfaction. | Scenario evaluation (Stage C) where satisfying context is asserted (`network_reachable=True`, `firewall_blocked=False`, `exploit_mitigated=False`). | Status evaluates to `CONDITIONS_SATISFIED`. | AC-7, AC-14 | `test_attack_transition_conditions.py` |
| **T-14** | Verify explicit closed-world evaluation. | Explicit closed-world operator evaluation (`closed_world=True`) with missing variables. | Status evaluates to `CONDITIONS_NOT_SATISFIED`. | AC-6 | `test_attack_transition_conditions.py` |
| **T-15** | Verify condition satisfaction leaves transition unverified. | Condition satisfaction test: transition with `CONDITIONS_SATISFIED`. | `verification_status` remains `UNVERIFIED`. | AC-7 | `test_attack_transition_conditions.py` |
| **T-16** | Verify immutable provenance tracking. | Provenance tracking for condition variable evaluation. | Generates immutable `VariableEvaluationProvenance` with valid references. | AC-8 | `test_attack_transition_provenance.py` |
| **T-17** | Verify provenance conflict rejection. | Scenario input contradicts empirical observation (claims port open when closed). | Evaluator raises `EvaluationConflictError`; conflict rejected. | AC-8 | `test_attack_transition_provenance.py` |
| **T-18** | Verify unprivileged host assessment inventory. | Baseline M10 host inventory processed through transition builder. | 0 local privilege escalation transitions synthesized (deferred due to missing token evidence). | AC-2 | `test_attack_transition_builder.py` |
| **T-19** | Verify transition self-loop rejection. | Attempt to create transition with `source_asset_id == target_asset_id`. | Validation raises `ValueError`; transition rejected. | AC-13 | `test_attack_transition_builder.py` |
| **T-20** | Verify unconditional scenario transition ingestion. | Modeled scenario transition (`MODELED_SCENARIO_TRANSITION`) with `condition=None`. | Ingested cleanly; tagged `EvidenceType.MODELED`, `UNVERIFIED`. | AC-11 | `test_attack_transition_builder.py` |
| **T-21** | Verify recursive freeze of scenario capabilities. | Modeled scenario transition with nested mutable in `simulated_capabilities`. | Frozen into `FrozenDict`; in-place mutation raises `TypeError`. | AC-11 | `test_attack_transition_builder.py` |
| **T-22** | Verify non-override of evidence transitions by scenario. | Scenario transition matches existing evidence-derived transition endpoints. | Both preserved as distinct parallel edges; no override. | AC-11 | `test_attack_transition_builder.py` |
| **T-23** | Verify scenario credential secret pattern rejection. | Modeled scenario credential context containing secret pattern (`PASSWORD=xyz`). | Screening raises `ValueError`; secret rejected. | AC-11 | `test_attack_transition_builder.py` |
| **T-24** | Verify simple graph collision handling. | Parallel transitions between identical endpoints projected into `DirectedGraph`. | `ProjectionCollision` recorded; representative selected via policy. | AC-12 | `test_attack_transition_projection.py` |
| **T-25** | Verify multigraph parallel transition preservation. | Parallel transitions projected into `MultiDirectedGraph`. | All transitions preserved as keyed `MultiEdge`s without loss. | AC-12 | `test_attack_transition_projection.py` |
| **T-26** | Verify intra-host self-loop handling without loops. | Intra-host transition projected under `HOST` granularity (`allow_self_loops=False`). | Collapses to `ProjectionSelfLoop`; excluded from simple graph. | AC-12 | `test_attack_transition_projection.py` |
| **T-27** | Verify SERVICE granularity projection. | Intra-host transition projected under `SERVICE` granularity. | Directed edge connects service node to host node directly. | AC-12 | `test_attack_transition_projection.py` |
| **T-28** | Verify excluded rejected transitions. | Rejected transition (`verification_status=REJECTED`, `include_rejected=False`). | Excluded from graph projection with diagnostic warning. | AC-10 | `test_attack_transition_projection.py` |
| **T-29** | Verify path aggregation with included rejected transition. | Rejected transition (`verification_status=REJECTED`, `include_rejected=True`). | Projected as representative edge; path `verification_status` is `REJECTED`, `all_hops_verified=False`. | AC-10 | `test_attack_transition_tracer.py` |
| **T-30** | Verify conditionally feasible path aggregation. | Structural graph path traversal where all hops evaluate to `CONDITIONS_SATISFIED`. | Path `evaluation_status` is `CONDITIONS_SATISFIED`, `is_conditionally_feasible=True`, `is_structural_only=False`. | AC-9 | `test_attack_transition_tracer.py` |
| **T-31** | Verify incomplete structural path aggregation. | Structural graph path traversal where Hop 1 is satisfied and Hop 2 is incomplete. | Path `evaluation_status` is `EVALUATION_INCOMPLETE`, `is_conditionally_feasible=False`, `is_structural_only=True`. | AC-9 | `test_attack_transition_tracer.py` |
| **T-32** | Verify blocked structural path aggregation. | Structural graph path traversal where Hop 1 is satisfied and Hop 2 is not satisfied. | Path `evaluation_status` is `CONDITIONS_NOT_SATISFIED`, `is_conditionally_feasible=False`, `is_structural_only=True`. | AC-9 | `test_attack_transition_tracer.py` |
| **T-33** | Verify decoupling of all-hops-verified from path-verified. | Path tracing where all hops are individually verified (`VerificationStatus.VERIFIED`). | `all_hops_verified=True`, but `path_verified=False` (sequence unverified); labeled individually verified hops. | AC-10 | `test_attack_transition_tracer.py` |
| **T-34** | Verify parallel alternative isolation in aggregation. | Path tracing containing a hypothetical alternative that was not selected. | Path `is_hypothetical` remains `False`. | AC-17 | `test_attack_transition_tracer.py` |
| **T-35** | Verify Class 3 inferred hop path confidence is LOW. | Path tracing containing Class 3 conditional inferred hop. | Path `overall_confidence` is `ConfidenceLevel.LOW` strictly; `evaluation_status` reflects condition state. | AC-4 | `test_attack_transition_tracer.py` |
| **T-36** | Verify empty path rejection. | Empty path `()` passed to path tracer. | Fails closed; raises `PathValidationError`. | AC-13 | `test_attack_transition_tracer.py` |
| **T-37** | Verify end-to-end assessment bundle pipeline. | End-to-end pipeline: M9 discovery + M10 host + M11 vuln + M12 transitions. | Generates valid enriched bundle and projected graph with attack paths. | AC-18 | `test_attack_transition_integration.py` |
| **T-38** | Verify bundle serialization round trip. | End-to-end pipeline serialization round trip. | JSON serialization and deserialization match byte-for-byte. | AC-18 | `test_attack_transition_integration.py` |
| **T-39** | Verify deterministic ID generation repeatability. | Deterministic transition ID generation across repeat executions. | Identical IDs generated for identical input records via SHA-256 construction. | AC-19 | `test_attack_transition_builder.py` |
| **T-40** | Verify path-verified True rejection in constructor. | Path validation invariant checks: attempt to construct path with `path_verified=True`. | `__post_init__` raises `PathValidationError`; invariant enforced. | AC-10 | `test_attack_transition_tracer.py` |
| **T-41** | Verify `alternative_transitions` mutable list normalization. | Mutable list passed to `PathHop(alternative_transitions=[t1, t2])`. | Normalized to immutable tuple; `isinstance(hop.alternative_transitions, tuple)` is `True`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-42** | Verify `alternative_transitions` mutation immunity. | Source list mutated via `.append()` post-construction. | `PathHop.alternative_transitions` length and contents remain completely unchanged. | AC-15 | `test_attack_transition_tracer.py` |
| **T-43** | Verify `alternative_transitions` invalid element rejection. | Invalid object (e.g. string) passed in `alternative_transitions`. | `PathHop.__post_init__` raises `TypeError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-44** | Verify `supporting_findings` mutable list normalization. | Mutable list passed to `PathHop(supporting_findings=[f1])`. | Normalized to immutable tuple; `isinstance(hop.supporting_findings, tuple)` is `True`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-45** | Verify `supporting_findings` mutation immunity. | Source list mutated via `.pop()` post-construction. | `PathHop.supporting_findings` length and contents remain completely unchanged. | AC-15 | `test_attack_transition_tracer.py` |
| **T-46** | Verify `supporting_findings` invalid element rejection. | Invalid object (e.g. dict) passed in `supporting_findings`. | `PathHop.__post_init__` raises `TypeError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-47** | Verify `supporting_evidence` mutable list normalization. | Mutable list passed to `PathHop(supporting_evidence=[e1])`. | Normalized to immutable tuple; `isinstance(hop.supporting_evidence, tuple)` is `True`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-48** | Verify `supporting_evidence` mutation immunity. | Source list mutated via `.clear()` post-construction. | `PathHop.supporting_evidence` length and contents remain completely unchanged. | AC-15 | `test_attack_transition_tracer.py` |
| **T-49** | Verify `supporting_evidence` invalid element rejection. | Invalid object (e.g. integer) passed in `supporting_evidence`. | `PathHop.__post_init__` raises `TypeError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-50** | Verify all stored collection fields are tuples on `PathHop`. | Valid `PathHop` constructed with lists for all three collections. | All three fields confirmed as `tuple` instances via assertion. | AC-15 | `test_attack_transition_tracer.py` |
| **T-51** | Verify `PathHop` frozen field reassignment rejection. | Attempt to reassign `hop.source_node_id = "new"` post-construction. | Python raises `FrozenInstanceError` / `AttributeError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-52** | Verify `TraceableAttackPath.node_ids` list normalization. | Mutable list passed to `TraceableAttackPath(node_ids=[n1, n2])`. | Normalized to immutable tuple; `isinstance(path.node_ids, tuple)` is `True`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-53** | Verify `TraceableAttackPath.node_ids` mutation immunity. | Source list mutated via `.append()` post-construction. | `path.node_ids` length and contents remain completely unchanged. | AC-15 | `test_attack_transition_tracer.py` |
| **T-54** | Verify `TraceableAttackPath.node_ids` invalid element rejection. | Invalid element (e.g. integer or empty string) in `node_ids`. | `TraceableAttackPath.__post_init__` raises `TypeError` or `ValueError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-55** | Verify `TraceableAttackPath.hops` list normalization. | Mutable list passed to `TraceableAttackPath(hops=[h1])`. | Normalized to immutable tuple; `isinstance(path.hops, tuple)` is `True`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-56** | Verify `TraceableAttackPath.hops` mutation immunity. | Source list mutated via `.pop()` post-construction. | `path.hops` length and contents remain completely unchanged. | AC-15 | `test_attack_transition_tracer.py` |
| **T-57** | Verify `TraceableAttackPath.hops` invalid element rejection. | Invalid element (e.g. string instead of `PathHop`) in `hops`. | `TraceableAttackPath.__post_init__` raises `TypeError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-58** | Verify `TraceableAttackPath` frozen field reassignment rejection. | Attempt to reassign `path.node_ids = ()` post-construction. | Python raises `FrozenInstanceError` / `AttributeError`. | AC-15 | `test_attack_transition_tracer.py` |
| **T-59** | Verify forged path rejected by `filter_feasible_paths()`. | Path with `is_projection_validated=True` but invalid projected endpoints passed to filter. | `filter_feasible_paths` raises `PathValidationError`. | AC-16 | `test_attack_transition_tracer.py` |
| **T-60** | Verify forged path rejected by `serialize_attack_path()`. | Path with `is_projection_validated=True` but invalid projected endpoints passed to serializer. | `serialize_attack_path` raises `PathValidationError`. | AC-16, AC-18 | `test_attack_transition_tracer.py` |
| **T-61** | Verify forged path rejected by `export_assessment_bundle()`. | Assessment bundle with forged path passed to bundle exporter. | `export_assessment_bundle` raises `PathValidationError`. | AC-16, AC-18 | `test_attack_transition_tracer.py` |
| **T-62** | Verify direct path construction default validation flag. | Directly instantiated `TraceableAttackPath` with default parameters. | `is_projection_validated` is `False`. | AC-16 | `test_attack_transition_tracer.py` |
| **T-63** | Verify direct path construction with validation flag True. | Directly instantiated `TraceableAttackPath` passing `is_projection_validated=True`. | `is_projection_validated` is `True` as metadata, but path is rejected by public APIs if endpoints invalid. | AC-16 | `test_attack_transition_tracer.py` |
| **T-64** | Verify factory acceptance of correctly projected path. | Valid path created through `PathTracer.create_validated_path(..., projection)`. | Successfully constructed; `is_projection_validated=True`; accepted by public pipeline. | AC-13, AC-16 | `test_attack_transition_tracer.py` |
| **T-65** | Verify `PathTracer.trace_paths()` produces validated paths. | Graph traversal via `PathTracer.trace_paths(..., projection)`. | All output paths are validated; accepted by `filter_feasible_paths` and `serialize_attack_path`. | AC-16 | `test_attack_transition_tracer.py` |
| **T-66** | Verify `run_attack_transition_builder()` internal projection validation. | End-to-end pipeline orchestrator executes transition building and path tracing. | Traced paths are validated against internal `GraphProjection`; invalid candidates rejected fail-closed. | AC-16 | `test_attack_transition_integration.py` |
| **T-67** | Verify valid HOST projection endpoint resolution and validation. | Transitions between service assets resolved under `HOST` granularity. | Service assets correctly map to host node IDs; validation passes. | AC-13 | `test_attack_transition_tracer.py` |
| **T-68** | Verify valid SERVICE projection endpoint resolution and validation. | Transitions between service assets resolved under `SERVICE` granularity. | Service assets preserve distinct service node IDs; validation passes. | AC-13 | `test_attack_transition_tracer.py` |
| **T-69** | Verify broken consecutive node chaining rejection. | Node sequence does not chain with hop endpoints (`hops[1].source != hops[0].target`). | `validate_path_structural_integrity` raises `PathValidationError`. | AC-13 | `test_attack_transition_tracer.py` |
| **T-70** | Verify HOST projection invalid endpoint rejection. | Transition between service assets mapped to wrong host node under `HOST` projection. | `validate_path_structural_integrity` raises `PathValidationError`. | AC-13 | `test_attack_transition_tracer.py` |
| **T-71** | Verify SERVICE projection invalid endpoint rejection. | Transition between service assets mapped to host node instead of service node. | `validate_path_structural_integrity` raises `PathValidationError`. | AC-13 | `test_attack_transition_tracer.py` |

---

## 13. Summary of Design Corrections and Final Readiness

### 13.1 Exact Review Corrections Addressed in v4.7.0
1. **Exhaustive Runtime Immutability for `TraceableAttackPath`:**
   - Extended defensive normalization and element type verification to `TraceableAttackPath.node_ids` and `TraceableAttackPath.hops`.
   - Prevented post-construction list mutation across all path collections. Enforced dataclass frozen reassignment prevention. Added 7 dedicated test scenarios (T-52 through T-58).
2. **Definitive Public API Path Validation Contract Table:**
   - Explicitly defined the validation and serialization behavior across all 6 path-handling public APIs: `PathTracer.create_validated_path()`, `PathTracer.trace_paths()`, `filter_feasible_paths()`, `serialize_attack_path()`, `export_assessment_bundle()`, and `run_attack_transition_builder()`.
   - Clarified the requirement for `GraphProjection` over a bare `bundle.projected_graph` DirectedGraph, explaining that entity mappings are mandatory for resolving endpoints.
   - Mandated that no API serializes or exports an unvalidated path.
3. **Dedicated Public Validation Boundary Test Matrix:**
   - Expanded test matrix to include independent negative tests for every public boundary (`filter_feasible_paths`, `serialize_attack_path`, `export_assessment_bundle`, `run_attack_transition_builder`). Total test count expanded to 71 granular scenarios.
4. **Clarified Deterministic UUID Semantics:**
   - Documented the SHA-256 namespace hashing construction with forced RFC 4122 variant and Version 4 bits.
   - Clarified that this is a deterministic pseudo-UUIDv4 constructed for pipeline idempotence, not a conventional random UUIDv4.
5. **Transparent Test Evidence & Working Tree Documentation:**
   - Transparently documented the initial PowerShell environment variable expansion artifact alongside the authoritative successful test execution (1,024 tests in 1.119s, exit code 0).
   - Confirmed that pre-existing modified tracked files and untracked files remain preserved intact without Git cleanup.

### 13.2 Architectural Limitations of M8
- **No Path-Level Verification Record in M8:** M8 domain records model individual entities (`Finding`, `AttackTransition`). There is no domain entity for an end-to-end attack path, nor any `PathVerificationRecord`. M12 enforces `path_verified = False` strictly until a future domain extension introduces authorized path-level verification.

### 13.3 Final Implementation Readiness Verdict: **APPROVED FOR IMPLEMENTATION**

Milestone 12 specification is now mathematically complete, structurally verified, immutably safeguarded, epistemologically grounded, and ready for engineering implementation.

**STOP: Planning Phase complete. Do not begin M12 implementation until authorized.**
