# Project Specification

> [!NOTE]
> **Scope & Historical Context:** This specification records the original **Milestones 0–7 (M0–M7)** core directed-graph engine design and requirements. Subsequent milestones (**M8–M15**) extended the project with unified security domain models, scope-enforced network discovery, read-only host assessment, vulnerability correlation, attack transition synthesis, risk scoring, hypothetical domain mitigation simulation, a FastAPI backend, and a React frontend. For the current M1–M15 architecture and behavior, see [README.md](README.md), [docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md](docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md), [docs/M14_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md](docs/M14_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md), and [docs/M15_5_FINAL_STABILIZATION_REPORT.md](docs/M15_5_FINAL_STABILIZATION_REPORT.md).

## 1. Purpose and status

This document defines the design for the Cybersecurity Attack-Path and
Network Weakness Analyzer. It records the approved Milestone 0 design, the
Milestone 1 graph-foundation decisions, the Milestone 2 traversal and
attack-path enumeration design, the Milestone 3 critical-component
analysis implementation, the Milestone 4 defensive mitigation
analysis implementation, the Milestone 5 reporting layer implementation,
the Milestone 6 offline ingestion, analysis orchestration, and CLI
implementation, and the Milestone 7 modeled weaknesses, Boolean transition
conditions, and scenario metadata preservation implementation.

The project is an educational exercise in applying Discrete Mathematics to a
simulated network. The graph data model and core graph operations are
implemented in Milestone 1. Directed graph traversal (BFS, DFS) and bounded
simple attack-path enumeration are implemented in Milestone 2. Critical-node
and critical-edge analysis measuring protected target reachability reduction
are implemented in Milestone 3. Defensive mitigation scenarios and
baseline-versus-mitigated reachability and path comparisons are implemented
in Milestone 4. Structured human-readable text and machine-readable JSON
reporting are implemented in Milestone 5. Offline JSON network ingestion,
reusable analysis pipeline orchestration, and a scriptable CLI are
implemented in Milestone 6. Modeled weaknesses, safe AST-based Boolean transition
conditions, and scenario metadata preservation are implemented in Milestone 7.


## 2. Objectives and scope

### Objectives

The application will:

- Model a network as a directed graph.
- Represent exposed entry points and sensitive targets.
- Determine target reachability from exposed nodes.
- Enumerate modeled simple paths subject to explicit resource limits.
- Identify vertices and edges whose removal reduces modeled reachability.
- Apply simulated mitigations without changing the baseline graph.
- Compare baseline and mitigated reachability and paths.
- Produce deterministic, explainable results suitable for an academic
  demonstration.

### In scope

- Offline, simulated graph data.
- Directed graph construction and validation.
- Reachability and simple-path analysis.
- Critical-node and critical-edge analysis.
- Boolean or otherwise deterministic conditions on modeled transitions.
- Simulated node and edge mitigations.
- Human-readable and structured analysis results.
- Unit tests and documentation of mathematical assumptions.

### Out of scope

- Network sockets, host discovery, DNS queries, port scanning, or packet
  capture.
- Exploit execution, payload delivery, credential collection, or persistence.
- Vulnerability verification against real systems.
- Automated production remediation.
- Claims that a modeled path is an exploitable or verified vulnerability.
- A dashboard in Milestone 0; a future interface must use the same analysis
  contracts.

## 3. Functional requirements

The implementation must eventually:

1. Create a directed graph from validated node and edge records.
2. Preserve edge direction; an edge from `A` to `B` must not imply an edge
   from `B` to `A`.
3. Mark nodes as exposed, sensitive, both, or neither.
4. Represent optional modeled weakness metadata and transition conditions.
5. Find whether each sensitive target is reachable from each exposed source.
6. Enumerate simple paths without repeating a vertex within one path.
7. Enforce configurable maximum path depth and maximum returned path count.
8. Report when path enumeration is truncated.
9. Measure the effect of disabling each candidate node or edge.
10. Compare a baseline graph with one or more simulated mitigations.
11. Preserve the baseline graph when producing a mitigated scenario.
12. Label results as modeled analysis with verification status `not verified`.

## 4. Non-functional requirements

- **Safety:** No live-system interaction or network access.
- **Determinism:** Stable input ordering and stable result ordering.
- **Clarity:** Public concepts and output fields use graph-theory terminology.
- **Testability:** Core algorithms are separable from presentation.
- **Validation:** Invalid graph references and malformed records produce clear
  errors rather than silent fallbacks.
- **Resource awareness:** Potentially exponential path enumeration is bounded
  and reports incomplete output explicitly.
- **Maintainability:** Modules have focused responsibilities and typed data
  contracts where practical.
- **Portability:** The initial implementation should rely on the Python
  standard library.

## 5. Data contracts

The following contracts describe the planned logical data model. Exact Python
class names may be finalized during Milestone 1, but the required meaning and
validation rules must remain consistent.

### 5.1 Node

Required fields:

| Field | Type/meaning | Constraints |
|---|---|---|
| `id` | Non-empty string identifier | Unique within one graph |
| `label` | Human-readable non-empty string | Display name |
| `node_type` | Non-empty documented string | For example `workstation`, `server`, `database`, or `service` |
| `is_entry_point` | Boolean | Identifies a modeled entry point; defaults to `False` |
| `is_protected_target` | Boolean | Identifies a modeled target; defaults to `False` |
| `sensitivity` | Non-empty string | Defaults to `normal`; descriptive only |

Optional fields may describe a modeled weakness or explanatory label. They
must not be interpreted as evidence of a real vulnerability.

Node records are immutable after construction. The graph rejects duplicate
IDs. A node type or label does not imply a vulnerability.

### 5.2 Edge

Required fields:

| Field | Type/meaning | Constraints |
|---|---|---|
| `source` | Node identifier | Must exist in the graph |
| `target` | Node identifier | Must exist in the graph |

Optional fields:

| Field | Type/meaning |
|---|---|
| `condition` | Deterministic Boolean or documented logical condition |
| `label` | Human-readable transition description |
| `weakness` | Metadata describing a modeled weakness |

The Milestone 1 edge model contains only source and target identifiers.
Self-loops are allowed. Parallel edges are rejected for the same ordered pair,
while reverse-direction edges remain distinct. Future milestones may add
explicitly justified metadata without treating an edge as a verified
real-world connection.

### 5.3 Implemented graph operations

`DirectedGraph` uses an adjacency list and currently provides node and edge
addition/removal, existence checks, node and edge queries, vertex and edge
counts, emptiness checks, and independent copying. Query results are
deterministically ordered and internal mutable collections are not exposed.
Unknown nodes and nonexistent removals raise `KeyError`; duplicate nodes and
edges raise `ValueError`.

### 5.4 Graph

A graph contains:

- A unique collection of `Node` records.
- A collection of validated directed `Edge` records.
- An adjacency-list representation for outgoing edges.
- Optional graph metadata describing the scenario and assumptions.

Construction must reject duplicate node IDs, edges referencing missing nodes,
and malformed identifiers. Self-loops may be represented but must not cause
infinite traversal.

### 5.5 Analysis result

Every analysis result should include, as applicable:

| Field | Meaning |
|---|---|
| `scenario` | Baseline or mitigation scenario identifier |
| `paths` | Returned source-to-sensitive-target simple paths |
| `reachable_targets` | Targets reachable from at least one exposed source |
| `unreachable_targets` | Sensitive targets not reached |
| `critical_nodes` | Ranked or deterministically ordered node-impact records |
| `critical_edges` | Ranked or deterministically ordered edge-impact records |
| `truncated` | Whether requested path output is incomplete |
| `warnings` | Explicit limitations or validation notes |
| `verification_status` | Must state that the result is not verified against a real system |

Impact records should include the candidate identifier and measurable
baseline-versus-modified differences, such as lost reachable targets or lost
paths. A result must not silently convert an analysis limit into a claim that
no additional paths exist.

## 6. Module responsibilities

The package structure is:

```text
src/attack_path_analyzer/
├── __init__.py
├── models.py
├── graph.py
├── traversal.py
├── analysis.py
├── mitigation.py
├── reporting.py
├── loader.py
└── pipeline.py
```

- **`models.py`:** Immutable node and directed-edge data contracts with field
  validation.
- **`graph.py`:** Adjacency-list graph construction, validation, copying, and
  node/edge operations.
- **`traversal.py`:** Deterministic BFS reachability, BFS shortest-path discovery,
  DFS traversal, and bounded simple attack-path enumeration.
- **`analysis.py`:** Critical-node and critical-edge impact analysis measuring
  lost protected-target reachability under one-at-a-time component removals.
- **`mitigation.py`:** Defensive mitigation scenarios and baseline-versus-mitigated
  reachability and bounded simple-path comparison.
- **`reporting.py`:** Reporting layer converting pre-computed M1–M4 results into
  deterministic human-readable text and machine-readable JSON reports. Never
  reruns graph algorithms; accepts pre-computed results or `None` (not performed).
- **`loader.py`:** Schema-validated offline network ingestion from JSON files or
  in-memory dictionaries, supporting metadata and mitigation scenarios.
- **`pipeline.py`:** Reusable orchestration service executing the full analysis
  workflow and constructing an immutable `AnalysisReport`.
- **`__init__.py`:** Deliberate public exports for the graph foundation,
  traversal, critical component analysis, defensive mitigation, reporting,
  loader, and pipeline orchestration.


`main.py` should remain a thin entry point that assembles sample data, invokes
the modules, and displays results. It should not contain the core algorithms.

## 7. Algorithms and complexity

### Graph representation

Milestone 1 uses an adjacency list. Its storage complexity is `O(V + E)`, where `V` is the
number of vertices and `E` is the number of enabled or stored directed edges.
This is appropriate for sparse network models and supports direct traversal of
outgoing transitions.

### Reachability (Milestone 2)

Use breadth-first search or depth-first search with a visited set. For one
source, time complexity is `O(V + E)` and auxiliary space complexity is
`O(V)`. The visited set guarantees termination in cyclic graphs.

### Simple-path enumeration (Milestone 2)

Use depth-first backtracking with a path-local visited set. A path is recorded
only when it reaches a selected sensitive target. The path-local set prevents
repeated vertices within one path while allowing a vertex to occur in
different paths.

Enumerating all simple paths can be exponential in the graph size. The
algorithm is therefore output-sensitive and must support the limits in
Section 8. Excluding stored output, traversal state uses `O(V)` auxiliary
space; storing `P` paths of maximum length `L` can require `O(P * L)` space.

### Critical-node analysis (Milestone 3)

Remove or disable one intermediate candidate node at a time (excluding entry
points and protected targets), recompute reachability from entry points, and
compare with the baseline reachable protected targets. Time complexity is
\(O(|S|(V + E \log d_{\max}) + K_V(V + E + |S|(V + E \log d_{\max})))\), where
\(K_V \le V\) is the number of intermediate candidates and \(|S|\) is the number
of entry points.

### Critical-edge analysis (Milestone 3)

Disable one candidate edge at a time, recompute reachability from entry points,
and compare with the baseline reachable protected targets. Time complexity is
\(O(|S|(V + E \log d_{\max}) + E(V + E + |S|(V + E \log d_{\max})))\), where
\(E\) is the number of directed edges.

These recomputation-based algorithms are intentionally simple, explainable, and
deterministic. Advanced dominator or cut-set algorithms are not required.

## 8. Path limits and truncation

Path enumeration must accept:

- A maximum path depth, measured in vertices or clearly documented edges.
- A maximum number of returned paths.

Recommended defaults should be conservative and configurable rather than
hard-coded into the mathematical interpretation. When either limit prevents
complete enumeration:

1. Stop collecting additional paths according to the deterministic traversal
   order.
2. Set `truncated` to `true`.
3. Add a warning identifying the limit reached.
4. Avoid reporting the returned path count as the total path count.
5. State that reachability may still be independently complete if it was
   calculated by a non-enumerating traversal.

The implementation must distinguish “no path exists” from “no additional path
was returned because enumeration was truncated.”

## 9. Critical components

### Critical node

A node is critical relative to a defined scenario and metric when removing or
isolating it causes a measurable reduction in modeled attack reachability,
specifically when one or more protected targets become unreachable from
modeled entry points. In Milestone 3, candidate nodes are restricted to
intermediate nodes (excluding entry points and protected targets).

The result identifies the metric used: \(I(v) = |B(G) \setminus B(G - v)|\).
A node is not automatically a real-world single point of failure; it is critical
only within the supplied graph model.

### Critical edge

An edge is critical under the same principle when disabling that directed
transition causes a measurable reduction in modeled reachability to protected
targets: \(I(e) = |B(G) \setminus B(G - e)|\). Every directed edge is evaluated
as a candidate.

Direction matters: disabling `A -> B` must not disable `B -> A` unless both
edges were explicitly modeled for mitigation.


## 10. Mitigation comparison semantics

A mitigation is a simulated change to a graph, such as disabling one or more
intermediate nodes or directed transitions. In Milestone 4, this is
implemented by `MitigationScenario`, `MitigationComparisonResult`, and
`compare_mitigation`.

Comparison must:

- Keep the baseline graph unchanged.
- Record the mitigation description.
- Recompute the same metrics under the same limits.
- Report targets newly disconnected by the mitigation.
- Report paths removed from the baseline result when both path sets are
  complete and comparable.
- Report remaining paths and residual reachability.
- Preserve and display truncation warnings independently for each scenario.
- Identify mitigations with no modeled effect.

If either path result is truncated, the report must not claim that the
difference between returned path sets is the complete difference between all
possible paths. Reachability comparison should be reported separately.


## 11. Testing strategy and acceptance criteria

Tests will use deterministic in-memory graphs and must not require internet
access, live hosts, credentials, or external services.

### Unit-test areas

- Node and edge validation.
- Directed-edge behavior and adjacency-list operations.
- Duplicate and missing identifiers.
- Linear, branching, cyclic, self-loop, and disconnected graphs.
- Multiple exposed sources and sensitive targets.
- Reachability independent of path enumeration.
- Simple-path correctness and no repeated vertices.
- Maximum depth and maximum path count.
- Explicit truncation and warnings.
- Critical-node and critical-edge impact calculations.
- Baseline immutability during mitigation.
- Single-path and redundant-path mitigation scenarios.
- Deterministic result ordering and structured output.

### Measurable acceptance criteria

Milestone 1 implementation will be considered acceptable when:

1. All documented data-validation tests pass.
2. Directed traversal returns correct results for linear, branching, cyclic,
   and disconnected fixtures.
3. Small unrestricted fixtures return every expected simple path exactly once.
4. Path limits set `truncated` and warnings correctly.
5. A bridge node or edge is reported as reducing expected reachability.
6. A redundant path remains after removal of only one redundant component.
7. Baseline graphs remain unchanged after mitigation analysis.
8. No analysis test opens a network connection or interacts with a real
   system.
9. Reports clearly label results as modeled and not verified.
10. The documented test command completes successfully with no undiscovered
    or silently skipped core tests.

## 12. Mapping to Discrete Mathematics

| Project feature | Mathematical concept |
|---|---|
| Network model | Directed graph `G = (V, E)` |
| Devices and systems | Vertices |
| Directional transitions | Ordered edges |
| Adjacency list | Graph representation |
| Exposed-to-target analysis | Reachability |
| DFS path listing | Simple paths and path enumeration |
| Maximum path count/depth | Finite computational constraint on path output |
| Node impact | Vertex removal and connectivity comparison |
| Edge impact | Directed edge removal and connectivity comparison |
| Conditions | Boolean predicates and logical constraints |
| Mitigation comparison | Graph modification and property comparison |
| Redundant routes | Multiple paths and connectivity resilience |

The application should explain these mappings in its documentation and output
rather than presenting security terminology without the underlying graph
definition.

## 13. Simulation-only safety boundary

All data in the initial application is simulated or supplied as offline input.
The application must not perform live network access, scanning, exploitation,
or system modification.

A modeled weakness means that the graph encodes an undesirable relationship,
such as an exposed node having a path to a sensitive target. It does not mean
that a corresponding real service is vulnerable, reachable, exploitable, or
owned by the project user.

Reports must include a clear statement that:

- Findings are based on modeled inputs and assumptions.
- Findings are not verified real-world vulnerabilities.
- Absence of a modeled path is not proof of real-world security.
- Any real-world assessment would require separate authorization, evidence,
  and controlled security procedures.

## 14. Reporting API (Milestone 5)

### 14.1 Design principles

- The reporting layer converts pre-computed M1–M4 results into formatted
  output. It must never rerun any graph algorithm.
- Every analysis section is optional.  `None` means "not performed"; an
  empty tuple `()` means "performed, no results."  The implementation must
  not conflate these two states.
- Outputs are deterministic: identical `AnalysisReport` inputs produce
  byte-for-byte identical output on every call.
- No third-party dependencies. Only the Python standard library (`json`,
  `dataclasses`) is used.

### 14.2 Public API

| Symbol | Description |
|---|---|
| `AnalysisReport` | Frozen, slotted dataclass holding all optional report sections. |
| `build_analysis_report(graph, *, ...)` | Construct an `AnalysisReport` from a graph and pre-computed results. Does not mutate the graph. |
| `render_text_report(report)` | Return a deterministic plain-text string report. |
| `render_json_report(report)` | Return a deterministic JSON string (schema version `"1.0"`). |

### 14.3 None vs empty semantics

The reporting layer uses `None` to represent "analysis not performed" and an
empty collection to represent "analysis performed, no results."  This
distinction is preserved in both text output ("Not performed." vs "No results
found.") and JSON output (`null` vs `[]`).

### 14.4 Warning accumulation

`build_analysis_report` accumulates warnings from:

1. `path_enumeration.warning` when `path_enumeration.truncated` is `True`.
2. Each entry in `mitigation_comparison.warnings`.
3. Each string in the caller-supplied `extra_warnings` tuple.

All accumulated warnings are preserved in `AnalysisReport.report_warnings`
and emitted in the Limitations and Warnings section of both formats.

### 14.5 JSON schema version

The JSON output carries `"schema_version": "1.0"` at the top level to allow
future consumers to detect and handle schema evolution.

## 15. Offline Network Ingestion, Pipeline Orchestration, and CLI (Milestone 6)

### 15.1 Ingestion Contract (`loader.py`)

- **Schema Validation:** Ingests JSON documents conforming to Schema Version `"1.0"`. Required top-level keys are `"schema_version"`, `"nodes"`, and `"edges"`. Optional keys are `"metadata"` and `"mitigation"`. Unexpected keys are rejected.
- **Node Records:** Validates that IDs are unique non-empty strings. Label and node type must be non-empty strings. `is_entry_point` and `is_protected_target` must be strict booleans.
- **Edge Records:** Source and target must be existing node IDs in the network. Duplicate directed edges are rejected; self-loops are allowed.
- **Mitigation Scenario:** Optional object specifying `disabled_nodes` and `disabled_edges`. Disabling entry points or protected targets is rejected. References to missing nodes or edges raise errors.
- **Container:** `LoadedNetwork` is a frozen, slotted dataclass containing `graph`, `scenario`, and `metadata`, supporting tuple unpacking `(graph, scenario, metadata)`.

### 15.2 Analysis Orchestration (`pipeline.py`)

- **AnalysisConfiguration:** Configures `max_paths` (default 100), `max_depth` (default `None`), optional report `title`, and caller-supplied `extra_warnings`.
- **Workflow:** Extracts entry points and targets, identifies reachable targets, discovers shortest paths, enumerates simple paths under a global resource budget, evaluates critical components, executes mitigation comparison (if scenario provided), and constructs an immutable `AnalysisReport`.
- **Global Path Budget:** To avoid exponential explosion across multiple entry points and targets, `max_paths` applies globally across all pairs evaluated in deterministic order. Truncation flags and limit warnings are accurately set and propagated.
- **Immutability:** The input graph is never mutated during pipeline execution.

### 15.3 Command-Line Interface (`main.py`)

- **Zero-Argument Mode:** Preserves the complete legacy interactive walkthrough and outputs both structured text and JSON reports.
- **CLI Options:**
  - `-i, --input PATH`: Path to offline network JSON document.
  - `--demo`: Analyzes the built-in 6-node demonstration network.
  - `-f, --format {text,json,both}`: Chooses output formatting (default: `text` for `--input`, `both` for `--demo`).
  - `-o, --output PATH`: Redirects report output to file (creating parent directories if necessary).
  - `--max-paths INT`: Configures global path enumeration budget.
  - `--max-depth INT`: Configures maximum path search depth in edges.
- **Exit Codes:**
  - `0`: Execution succeeded.
  - `1`: Domain or network validation error (schema mismatch, missing edge endpoint).
  - `2`: CLI argument error, file I/O error, or JSON syntax error.

## 16. Modeled Weaknesses, Boolean Conditions, and Scenario Metadata (Milestone 7)

### 16.1 Propositional Condition Grammar and Evaluation (`conditions.py`)

- **Grammar:** Pure propositional logic over string identifiers: \(\text{Expr} \Coloneqq \text{Ident} \mid \text{Expr and Expr} \mid \text{Expr or Expr} \mid \mathbf{not} \text{ Expr} \mid \mathbf{(}\text{Expr}\mathbf{)} \mid \mathbf{True} \mid \mathbf{False}\).
- **Safety Boundaries:** Max string length 256 characters. Max identifier length 64 characters (`^[A-Za-z_][A-Za-z0-9_]*$`, no Python reserved keywords). Max AST nesting depth 8.
- **Resource Protection:** Bounded iterative pre-validation checks parenthesis and unary `not` nesting before parsing to prevent parser recursion overflow. AST walking rejects unauthorized nodes (calls, attribute access, indexing, comparisons, dynamic execution).
- **Closed-World Semantics:** `evaluate_condition(condition, context)` evaluates identifiers as `True` if present in `context`, `False` otherwise. Short-circuiting is enforced. `condition=None` evaluates to `True`.

### 16.2 Edge Metadata and Storage (`models.py`, `graph.py`)

- **Edge Dataclass:** Keyword-only optional metadata: `condition: str | None = None`, `weakness: str | None = None`, `label: str | None = None`. Existing positional call `Edge("A", "B")` preserved.
- **DirectedGraph Edge Storage:** `DirectedGraph` maintains `self._edges: dict[tuple[str, str], Edge]`. Edge identity remains the ordered `(source, target)` pair, strictly rejecting duplicates regardless of metadata.
- **Query and Copy:** `get_edge(source, target)` retrieves stored `Edge` records. `edges()` returns records in deterministic order. `copy()` independently clones edge records.

### 16.3 Conditional Graph Traversal and Analysis

- **Traversal Filtering:** `bfs_reachable`, `bfs_shortest_path`, `dfs_traversal`, and `find_simple_paths` accept optional `context: frozenset[str] | None = None` and filter outgoing transitions by condition passability.
- **Critical Component Analysis:** `analyze_critical_nodes` and `analyze_critical_edges` evaluate reachability reduction under active context.
- **Mitigation Invariance:** `compare_mitigation` evaluates both baseline and mitigated graphs under the exact same context, preserving the reachability monotonicity invariant.

### 16.4 Ingestion, Precedence, and Reporting

- **Schema 1.1 Support:** Ingests Schema 1.1 documents with edge conditions/weaknesses and optional root `"context"`. Retains strict Schema 1.0 validation rejecting conditional fields.
- **Context Precedence:** CLI `--context` / `-c` > document root `"context"` > default `frozenset()`. An explicitly empty CLI flag (`-c`) clears document context.
- **Metadata Isolation:** Validated metadata is deeply copied and sorted deterministically on JSON output. Target sensitivities are reported in additive field `"target_sensitivities"`.
- **Demo Invariance:** The zero-argument legacy demonstration output matches baseline byte-for-byte in both text and JSON formats.
