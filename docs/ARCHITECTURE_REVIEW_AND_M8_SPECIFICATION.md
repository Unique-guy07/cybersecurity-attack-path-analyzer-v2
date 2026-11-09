# Architecture Review and M8 Specification: Cybersecurity Attack-Path and Network Weakness Analyzer

**Project:** Cybersecurity Attack-Path and Network Weakness Analyzer  
**Local Repository:** `D:\VIT SYLLABUS\SY\Sem 3\DM\cybersecurity-attack-path-analyzer-v2`  
**GitHub Repository:** `https://github.com/Unique-guy07/cybersecurity-attack-path-analyzer-v2`  
**Git Baseline Commit:** `4a061aa chore: establish verified M1-M7 baseline`  
**Python Runtime:** Python 3.14.3 (`.venv`) on Windows (win32 / x64)  
**Dependencies:** Zero external runtime dependencies (`requirements.txt` standard-library only)  
**Test Suite Status:** 317 tests passing (`python -m unittest discover -s tests -p "test_*.py"`, execution time: 0.067s)  
**Review Date:** 2026-11-05  
**Review Type:** Read-Only Architectural Review & Milestone 8 Engineering Specification  

---

## 1. Executive Summary

This architecture review provides an exhaustive technical audit of the Milestone 1 through Milestone 7 (M1–M7) baseline of the **Cybersecurity Attack-Path and Network Weakness Analyzer (V2)** repository and establishes a formal engineering specification for **Milestone 8 (Unified Security Data Model)** and the subsequent M9–M17 roadmap.

### 1.1 Implementation Baseline Assessment
The existing V2 codebase represents an exceptionally clean, modular, and mathematically rigorous Discrete Mathematics prototype. It implements directed graph construction, cycle-safe Breadth-First Search (BFS) reachability, BFS shortest-path derivation, Depth-First Search (DFS) preorder traversal, bounded simple attack-path backtracking, intermediate critical-node and critical-edge impact analysis, non-destructive defensive mitigation simulation, deterministic text and JSON reporting, schema-validated JSON network ingestion, and safe Abstract Syntax Tree (AST)-based propositional Boolean transition condition evaluation. 

The test suite contains **317 unit and integration tests** across 10 test modules. Fresh test execution within the local Python 3.14.3 virtual environment confirms that all 317 tests pass deterministically with zero errors and zero failures in 0.067 seconds.

However, the current platform is an **offline, simulated graph model analyzer**. It is not a live network scanner, vulnerability assessor, or penetration testing platform. It analyzes explicitly provided graph models; it does not discover network devices, inspect operating systems, query external vulnerability feeds, manage credentials, persist assessment runs, or execute exploits.

### 1.2 Summary of Previous Audit Findings
An empirical investigation of the five previously raised architectural concerns was conducted by inspecting source code and executing targeted verification scripts against the running Python runtime. **All five concerns are confirmed:**
1. **M7 Edge Metadata Loss in M5 Reports (Confirmed):** Edge `weakness`, `condition`, and `label` attributes are accepted by `loader.py` and stored in `Edge` instances, but `analysis.py`'s `EdgeImpact` record and `reporting.py`'s JSON and plain-text serializers drop these fields entirely.
2. **Report Schema Versioning Mismatch (Confirmed):** The ingestion loader accepts input documents conforming to schema `"1.0"` or `"1.1"`, but `LoadedNetwork` drops the input schema version, and `build_analysis_report()` hardcodes an output report `schema_version` of `"1.0"`.
3. **Unnecessary Graph Copying in Criticality Analysis (Confirmed):** `analyze_critical_nodes()` and `analyze_critical_edges()` duplicate the entire graph via `graph.copy()` once per candidate, yielding an $O(K \cdot (|V| + |E|))$ allocation cost.
4. **Lack of Parallel Directed Edges (Confirmed):** `DirectedGraph` explicitly enforces simple directed graphs by keying edge storage on `(source, target)`. A second transition between the same endpoints with distinct weaknesses or conditions raises `ValueError: edge already exists`.
5. **Recursion-Depth Vulnerability (Confirmed):** Recursive implementations in `dfs_traversal()` and `find_simple_paths()` trigger `RecursionError: maximum recursion depth exceeded` on deep linear graphs exceeding Python's call-stack limit (~1,000 frames).

### 1.3 Strategic Direction for Milestone 8 (M8)
Milestone 8 must **not** attempt to build a monolithic mega-model encompassing every conceivable cybersecurity concept, nor should it introduce premature external dependencies (such as ORMs, web frameworks, or live scanners). 

Instead, M8 must deliver a **unified, source-neutral security data contract** centered around eight core entities:
- `Assessment` (root lifecycle, scope, and configuration)
- `Asset` (common assessment-owned inventory identity)
- `Host` (physical/virtual computer system, referencing Asset)
- `Service` (network endpoint/daemon, referencing Host and Asset)
- `Observation` (first-class normalized statement of fact from an authorized source)
- `Evidence` (immutable supporting artifact reference, digest, or excerpt)
- `Finding` (analytical interpretation synthesized from observations and evidence)
- `AttackTransition` (modeled directed prerequisite-bounded attack step)

Crucially, M8 establishes four orthogonal status dimensions:
1. **Evidence Type:** `observed` vs. `inferred` vs. `modeled`
2. **Transition Evaluation Status:** `not_evaluated` vs. `conditions_satisfied` vs. `conditions_not_satisfied` vs. `evaluation_incomplete`
3. **Verification Status:** `unverified` vs. `verified` vs. `rejected`
4. **Confidence Level:** `low` vs. `medium` vs. `high` vs. `unknown`

Under this design, **a modeled attack path is never conflated with a verified exploitable vulnerability**, and high observation confidence never automatically elevates an unverified finding. Integration with the existing graph engine is mediated by a dedicated `GraphProjection` adapter layer, preserving full backward compatibility with M1–M7 while laying the groundwork for transition-ID-based multigraph analysis.

---

## 2. Current Repository Assessment

### 2.1 Repository Layout and Metrics
The repository exhibits a clean layout separating implementation, test suites, documentation, and configuration:

```text
cybersecurity-attack-path-analyzer-v2/
├── .gitignore
├── main.py                          # CLI orchestration entry point (13,051 bytes, 360 lines)
├── PROJECT_PROPOSAL.md              # Academic project proposal and DM alignment (4,093 bytes)
├── PROJECT_SPEC.md                  # Comprehensive functional and design specification (26,713 bytes)
├── README.md                        # User guide and milestone summary (7,069 bytes)
├── requirements.txt                 # Dependency manifest (standard library only)
├── docs/
│   ├── algorithms.md                # Mathematical definitions and algorithm details (813 lines)
│   └── ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md  # Target specification deliverable
├── examples/                        # Offline demonstration networks (JSON)
├── src/
│   └── attack_path_analyzer/        # Core package (10 modules, 2,508 lines total)
│       ├── __init__.py              # Public package exports (68 lines)
│       ├── analysis.py              # Critical node and edge analysis (194 lines)
│       ├── conditions.py            # AST-based propositional logic engine (176 lines)
│       ├── graph.py                 # Directed adjacency-list graph engine (132 lines)
│       ├── loader.py                # Schema-validated JSON network loader (363 lines)
│       ├── mitigation.py            # Defensive mitigation comparison (331 lines)
│       ├── models.py                # Frozen Node and Edge data records (47 lines)
│       ├── pipeline.py              # Orchestration pipeline (227 lines)
│       ├── reporting.py             # Deterministic text and JSON reporting (714 lines)
│       └── traversal.py             # BFS, DFS, and simple-path algorithms (256 lines)
└── tests/                           # Test suite (11 files, 3,446 lines total)
    ├── __init__.py                  # Test package root
    ├── test_analysis.py             # M3 critical-component tests (505 lines, 42 tests)
    ├── test_conditional_integration.py # M7 conditional analysis tests (341 lines, 28 tests)
    ├── test_conditions.py           # M7 AST condition evaluator tests (161 lines, 24 tests)
    ├── test_graph.py                # M1 graph data structure tests (178 lines, 23 tests)
    ├── test_loader.py               # M6/M7 loader and schema tests (284 lines, 30 tests)
    ├── test_main.py                 # M6 CLI and demonstration tests (213 lines, 19 tests)
    ├── test_mitigation.py           # M4 mitigation comparison tests (759 lines, 48 tests)
    ├── test_pipeline.py             # M6 pipeline integration tests (212 lines, 23 tests)
    ├── test_reporting.py            # M5 reporting and formatting tests (641 lines, 47 tests)
    └── test_traversal.py            # M2 traversal and path enumeration tests (313 lines, 33 tests)
```

### 2.2 Runtime Environment and Dependency Hygiene
- **Runtime Version:** Python 3.14.3.
- **Third-Party Dependencies:** Zero. The implementation relies entirely on Python standard library modules (`dataclasses`, `collections`, `typing`, `json`, `math`, `re`, `pathlib`, `ast`, `sys`, `unittest`).
- **Standard Sandbox Compatibility:** The entire test suite and CLI run fully inside the execution sandbox without requiring network access, administrative privileges, or native external binaries.

### 2.3 Module Architecture and Dependency Flow
The package architecture strictly enforces a unidirectional dependency hierarchy. High-level orchestrators depend on domain algorithms, which depend on core graph data structures:

```mermaid
flowchart TD
    subgraph Presentation & Entry
        CLI[main.py]
    end

    subgraph Orchestration & Ingestion
        Pipeline[pipeline.py]
        Loader[loader.py]
    end

    subgraph Analytical Engines
        Reporting[reporting.py]
        Mitigation[mitigation.py]
        Analysis[analysis.py]
        Traversal[traversal.py]
        Conditions[conditions.py]
    end

    subgraph Core Graph Foundation
        Graph[graph.py]
        Models[models.py]
    end

    CLI --> Loader
    CLI --> Pipeline
    Pipeline --> Loader
    Pipeline --> Traversal
    Pipeline --> Analysis
    Pipeline --> Mitigation
    Pipeline --> Reporting
    Loader --> Models
    Loader --> Graph
    Loader --> Mitigation
    Loader --> Conditions
    Analysis --> Graph
    Analysis --> Traversal
    Mitigation --> Graph
    Mitigation --> Traversal
    Mitigation --> Analysis
    Reporting --> Graph
    Reporting --> Analysis
    Reporting --> Mitigation
    Reporting --> Traversal
    Traversal --> Graph
    Traversal --> Conditions
    Graph --> Models
    Models -.-> Conditions
```

Module responsibilities are cleanly isolated:
- `models.py`: Immutable value types (`Node`, `Edge`).
- `graph.py`: Deterministic directed adjacency-list graph representation (`DirectedGraph`).
- `traversal.py`: Graph traversals (BFS, DFS) and resource-bounded simple attack-path enumeration.
- `analysis.py`: Single-failure sensitivity analysis identifying critical vertices and edges.
- `mitigation.py`: Defensive scenario simulation comparing baseline and mitigated reachability.
- `reporting.py`: Pure presentation layer formatting precomputed results into deterministic plain-text and JSON.
- `loader.py`: Ingestion adapter validating input dictionaries/JSON against Schemas 1.0 and 1.1.
- `pipeline.py`: Reusable coordinator executing end-to-end analysis workflows.
- `main.py`: Command-line interface providing argument parsing, error formatting, and demo execution.

---

## 3. M1–M7 Implementation Review

### 3.1 Milestone-by-Milestone Audit

#### M1 — Graph Foundation (`models.py`, `graph.py`)
- **Status:** Fully implemented and verified.
- **Details:** `Node` is a frozen dataclass with slots storing `id`, `label`, `node_type`, `is_entry_point`, `is_protected_target`, and `sensitivity`. `Edge` stores `source`, `target`, `condition`, `weakness`, and `label`. `DirectedGraph` manages adjacency lists via `_adjacency: dict[str, set[str]]` and stores edges in `_edges: dict[tuple[str, str], Edge]`. Queries return sorted tuples for determinism. Independent graph cloning is supported via `copy()`.
- **Limitation:** Storage is keyed on `(source, target)`. Parallel directed edges are rejected.

#### M2 — Graph Traversal and Path Enumeration (`traversal.py`)
- **Status:** Fully implemented for bounded graphs; recursion limitation present.
- **Details:** `bfs_reachable()` computes reachability from a source in $O(|V| + |E|)$ time using `collections.deque`. `bfs_shortest_path()` uses an optimal predecessor map `dict[str, str | None]` to reconstruct shortest paths without maintaining full paths in queue memory. `dfs_traversal()` performs preorder DFS. `find_simple_paths()` performs backtracking path search using a path-local visited set, bounded by `max_paths` (default 100) and `max_depth`.
- **Limitation:** `dfs_traversal()` and `find_simple_paths()` rely on Python call-stack recursion and crash on deep topologies.

#### M3 — Critical Node and Edge Analysis (`analysis.py`)
- **Status:** Fully implemented; scaling inefficiency present.
- **Details:** `analyze_critical_nodes()` evaluates intermediate vertices (excluding entry points and protected targets). An intermediate node is critical if its removal reduces the baseline reachable protected targets (`impact_count > 0`). `analyze_critical_edges()` evaluates all directed edges. Both return strongly typed impact records (`NodeImpact`, `EdgeImpact`).
- **Limitation:** Evaluates candidates by executing `graph.copy()` and `remove_node()` / `remove_edge()` on every iteration, leading to $O(K \cdot (|V| + |E|))$ allocation overhead.

#### M4 — Defensive Mitigation Analysis (`mitigation.py`)
- **Status:** Fully implemented and verified.
- **Details:** `MitigationScenario` encapsulates sets of `disabled_nodes` and `disabled_edges`. `compare_mitigation()` clones the baseline graph, disables specified components, recomputes reachability and bounded paths, and generates a comprehensive `MitigationComparisonResult` tracking retained targets, lost targets, reachability reduction flags, removed paths, and new paths.

#### M5 — Reporting (`reporting.py`)
- **Status:** Fully implemented; edge metadata omission present.
- **Details:** `AnalysisReport` acts as an immutable container. `render_text_report()` outputs an 8-section plain-text report with section headers and disclaimers. `render_json_report()` outputs a schema-validated, byte-for-byte deterministic JSON string. Disclaimers explicitly label results as simulated and unverified.
- **Limitation:** Serializers drop M7 edge metadata (`weakness`, `condition`, `label`) from critical edge and mitigation sections. Hardcodes output schema version to `"1.0"`.

#### M6 — Data Ingestion and Orchestration (`loader.py`, `pipeline.py`, `main.py`)
- **Status:** Fully implemented and verified.
- **Details:** `loader.py` enforces Schema 1.0 and Schema 1.1 constraints, rejecting unknown keys, malformed types, duplicate IDs, and invalid references. `pipeline.py` coordinates reachability, shortest paths, bounded simple paths, critical analysis, and mitigation comparison into an `AnalysisReport`. `main.py` provides CLI flags (`--input`, `--json`, `--output`, `--context`, `--max-paths`, `--max-depth`, `--demo`).

#### M7 — Conditional Weakness Modelling (`conditions.py`, `loader.py`, `traversal.py`)
- **Status:** Fully implemented and verified.
- **Details:** `conditions.py` implements a secure, sandbox-safe recursive descent Boolean parser using Python's `ast.parse` in `eval` mode. Supported operations are restricted to `ast.Expression`, `ast.Name`, `ast.UnaryOp` (`ast.Not`), and `ast.BoolOp` (`ast.And`, `ast.Or`). Identifiers are validated against regex `^[A-Za-z_][A-Za-z0-9_]*$` with a 64-character limit. Traversals filter edge traversal using `evaluate_condition(edge.condition, context)` under closed-world semantics (unspecified condition variables evaluate to `False`).

### 3.2 Audit Classification Matrix

| Capability / Area | Implementation Status | Technical Debt / Weakness | Code Reference |
|---|---|---|---|
| Graph Data Structure | **Correct** | Rejects parallel edges between same node pair | [graph.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/graph.py#L61-L71) |
| BFS Reachability & Shortest Path | **Correct** | Predecessor map optimal; neighbor sorting ensures determinism | [traversal.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/traversal.py#L21-L113) |
| DFS & Path Backtracking | **Partially Implemented** | Recursive call stack vulnerable to `RecursionError` | [traversal.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/traversal.py#L139-L146) |
| Criticality Analysis | **Correct** | Copies entire graph $O(K)$ times instead of mask/filter | [analysis.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/analysis.py#L142-L213) |
| Mitigation Comparison | **Correct** | Bounded path diff correctly flags incomplete comparison | [mitigation.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/mitigation.py#L182-L331) |
| Text & JSON Reporting | **Partially Implemented** | Drops M7 edge weakness/condition/label metadata | [reporting.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/reporting.py#L660-L670) |
| Schema Ingestion | **Correct** | Drops input schema version in `LoadedNetwork` | [loader.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/loader.py#L74-L89) |
| Boolean Condition Evaluator | **Correct** | Safe AST parsing; strictly bounded identifier syntax | [conditions.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/conditions.py#L38-L176) |
| Node Weakness Metadata | **Missing** | Described in spec 5.1 but absent in `Node` & `loader.py` | [models.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/models.py#L11-L31) |

---

## 4. Previous Audit Findings

To establish rigorous ground truth, each of the five previously raised concerns was empirically tested against the V2 implementation.

```text
========================================================================================
AUDIT VERIFICATION SUMMARY
========================================================================================
Finding 1: M7 edge metadata not preserved in M5 reports       -> CONFIRMED (Defect)
Finding 2: Report schema version does not reflect input        -> CONFIRMED (Contract Mismatch)
Finding 3: Critical analysis performs redundant graph copies   -> CONFIRMED (Inefficiency)
Finding 4: Graph rejects parallel directed edges               -> CONFIRMED (Modeling Limit)
Finding 5: Recursive traversal triggers RecursionError         -> CONFIRMED (Call-Stack Limit)
========================================================================================
```

### Finding 1: M7 Edge Weakness and Label Metadata Not Preserved in M5 Reports
- **Classification:** **CONFIRMED**
- **Evidence:**  
  When an edge with Schema 1.1 metadata (`weakness='CWE-287'`, `label='Auth Bypass'`, `condition='cond_x'`) is analyzed through `run_analysis_pipeline()`, the resulting `AnalysisReport` completely omits these attributes from critical edge analysis and mitigation output.
  Empirical verification script:
  ```python
  net = load_network_from_dict({
      "schema_version": "1.1",
      "nodes": [
          {"id": "a", "label": "A", "node_type": "host", "is_entry_point": True},
          {"id": "b", "label": "B", "node_type": "host"},
          {"id": "c", "label": "C", "node_type": "host", "is_protected_target": True}
      ],
      "edges": [
          {"source": "a", "target": "b", "condition": "cond_x", "weakness": "CWE-287", "label": "Auth Bypass"},
          {"source": "b", "target": "c"}
      ],
      "context": ["cond_x"]
  })
  rep = run_analysis_pipeline(net.graph, context=net.context)
  print("CWE-287 in JSON:", "CWE-287" in render_json_report(rep))  # Output: False
  print("CWE-287 in Text:", "CWE-287" in render_text_report(rep))  # Output: False
  ```
  Code inspection shows `EdgeImpact` in [analysis.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/analysis.py#L41-L52) only defines `source`, `target`, `baseline_targets`, `retained_targets`, `lost_targets`, `impact_count`, and `is_critical`. The serializers in [reporting.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/reporting.py#L557-L559) and [reporting.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/reporting.py#L660-L670) only format endpoints.
- **Recommended Action:** Extend `EdgeImpact` (or wrap it in an enriched report model) to include `condition`, `weakness`, and `label` (or future `transition_id`), and update text/JSON serializers accordingly in the report schema adapter.

### Finding 2: Reporting Schema Versioning Does Not Correctly Represent Input Schema
- **Classification:** **CONFIRMED**
- **Evidence:**  
  `loader.py` accepts both `"1.0"` and `"1.1"` documents ([loader.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/loader.py#L29)). However, `LoadedNetwork` ([loader.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/loader.py#L75-L89)) discards the input schema version. In [reporting.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/reporting.py#L32), `_SCHEMA_VERSION = "1.0"` is hardcoded, and `build_analysis_report()` always sets `schema_version="1.0"`. Thus, a Schema 1.1 input file generates a Schema 1.0 report with no record of input schema lineage.
- **Recommended Action:** Decouple schema version concepts into three distinct fields: `input_schema_version`, `domain_schema_version`, and `report_schema_version`.

### Finding 3: Critical-Node and Critical-Edge Analysis Performs Unnecessary Graph Copies
- **Classification:** **CONFIRMED**
- **Evidence:**  
  In [analysis.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/analysis.py#L142-L143) and [analysis.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/analysis.py#L212-L213), every candidate intermediate node and candidate edge triggers `scenario_graph = graph.copy()` followed by node/edge deletion.
  By monkeypatching `DirectedGraph.copy` during testing, a graph with 5 intermediate nodes and 10 edges was confirmed to execute `DirectedGraph.copy()` exactly 5 times during node analysis and 10 times during edge analysis. For a graph with $|V| = 1,000$ and $|E| = 5,000$, this performs thousands of memory allocations and dictionary copies.
- **Recommended Action:** Implement masked or filtered traversal in `bfs_reachable()`, allowing candidate exclusions (e.g., `excluded_node: str | None`, `excluded_edge: tuple[str, str] | None`) without cloning the graph data structure.

### Finding 4: The Current Graph Model Does Not Support Parallel Directed Edges
- **Classification:** **CONFIRMED**
- **Evidence:**  
  `DirectedGraph.add_edge()` enforces simple graphs ([graph.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/graph.py#L61-L62)):
  ```python
  g = DirectedGraph()
  g.add_node(Node('a', 'A', 'host'))
  g.add_node(Node('b', 'B', 'host'))
  g.add_edge('a', 'b', weakness='CWE-287')
  g.add_edge('a', 'b', weakness='CWE-89')  # Raises ValueError: edge already exists: a -> b
  ```
  In security analysis, two systems frequently have multiple independent transition paths (e.g., SSH vs. SMB vs. Web), each with different vulnerabilities, conditions, and mitigations. Keying edges by `(source, target)` prevents representing real-world attack surfaces.
- **Recommended Action:** Introduce stable `transition_id` as the primary identifier for edges in M8, and plan a transition to multigraph-capable storage under M8.5.

### Finding 5: Recursive DFS and Simple-Path Enumeration Encounter Recursion Limits
- **Classification:** **CONFIRMED**
- **Evidence:**  
  In [traversal.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/traversal.py#L139-L147) and [traversal.py](file:///D:/VIT%20SYLLABUS/SY/Sem%203/DM/cybersecurity-attack-path-analyzer-v2/src/attack_path_analyzer/traversal.py#L240-L281), `dfs_traversal` and `find_simple_paths` use recursive inner functions (`_dfs`, `_backtrack`).
  Executing either function on a directed linear chain of 1,200 nodes produces:
  ```text
  RecursionError: maximum recursion depth exceeded
  ```
  Even when `max_depth` is specified, if `max_depth > sys.getrecursionlimit()`, the process crashes.
- **Recommended Action:** Refactor `_dfs` and `_backtrack` to use explicit heap-allocated stacks (`list` with `.pop()`) to support arbitrarily deep topologies safely.

---

## 5. Existing Architectural Limitations

The architectural limits of the M1–M7 codebase must be understood so that M8 does not build upon unexamined assumptions:

1. **Topology Graph vs. Security Inventory:** The graph models connectivity and abstract transitions. It has no concepts of IP addresses, MAC addresses, operating system versions, running services, network ports, software packages, or CVE records.
2. **Coarse Transition Identity:** Edges are identified strictly by `(source, target)` node pairs. Distinct transitions between the same nodes cannot co-exist.
3. **Absence of Provenance and Temporal Context:** The model lacks fields for observation timestamps, collection methods, collector identity, or audit trails.
4. **Binary Reachability vs. Evidence Rigor:** The graph treats an edge as passable if its Boolean condition evaluates to `True`. There is no representation of confidence, evidence artifacts, or verification state.
5. **Coupled Schema Assumptions:** The ingestion layer assumes a single JSON document containing both graph topology and mitigation scenarios. It cannot ingest disparate observations incrementally.
6. **In-Memory Volatility:** The system is purely in-memory. There is no persistence layer, caching mechanism, or transactional state management.
7. **Single-User CLI Operation:** The application is driven strictly via CLI flags or Python library calls. There is no API, session management, or multi-tenant separation.
8. **Scalability Boundaries:** Graph cloning during criticality analysis and recursive path enumeration prevent scaling to large enterprise networks (thousands of nodes).

---

## 6. Target Platform Architecture

### 6.1 Architectural Vision and Principles
The target platform is a modular, evidence-based security assessment framework. It bridges low-level network discovery and system assessment with high-level discrete mathematical attack-path analysis.

```mermaid
flowchart TD
    subgraph Assessment Control
        ScopeMgr[1. Assessment Management & Scope Enforcement]
    end

    subgraph Collection Adapters (Passive & Active)
        NetDisc[2. Network Discovery\nNmap / ARP / Passive]
        HostAss[3. Host Assessment\npsutil / WMI / SSH]
        VulnFeed[5. Vulnerability Intel\nNVD / CVE API / Advisories]
    end

    subgraph Data Normalization & Synthesis
        ObsSink[4. Normalized Observation Ingestion]
        CorrEngine[6. Entity Resolution & Correlation Engine]
        DomainStore[(7. Unified Security Data Store\nAssets, Evidence, Findings)]
    end

    subgraph Graph Synthesis & Analytical Engine
        TransBuilder[8. Attack-Transition Builder & Condition Binder]
        GraphEngine[9. Discrete Graph Engine\nM1-M4 Algorithms / Multigraph]
        RiskEngine[10. Risk Evaluation & Prioritization]
        MitEngine[11. Defensive Mitigation Simulator]
    end

    subgraph Delivery & Persistence
        ReportEngine[12. Reporting & Export Engine\nJSON / Text / HTML / PDF]
        BackendAPI[13. FastAPI Service & Persistence Layer]
        FrontendUI[14. React + TypeScript Dashboard & Cytoscape.js]
    end

    ScopeMgr --> NetDisc
    ScopeMgr --> HostAss
    NetDisc --> ObsSink
    HostAss --> ObsSink
    VulnFeed --> ObsSink
    ObsSink --> CorrEngine
    CorrEngine --> DomainStore
    DomainStore --> TransBuilder
    TransBuilder --> GraphEngine
    GraphEngine --> RiskEngine
    GraphEngine --> MitEngine
    RiskEngine --> ReportEngine
    MitEngine --> ReportEngine
    DomainStore --> BackendAPI
    GraphEngine --> BackendAPI
    BackendAPI --> FrontendUI
```

### 6.2 The Fourteen Target Platform Components

1. **Assessment Management:** Manages assessment lifecycle (creation, configuration, execution, archiving), defines explicit authorization boundaries (CIDR blocks, host lists), records operator identity, and enforces safety constraints.
2. **Network Discovery (M9):** Discovers responsive hosts, open ports, and running services via controlled, authorized active probing (Nmap) and passive listening. Emits normalized network observations.
3. **Individual System Assessment (M10):** Collects deep host configuration, OS build information, installed packages, user accounts, and local network interfaces using local or authenticated remote mechanisms (`psutil`, WMI, SSH).
4. **Security Information Collection:** Ingestion gateway validating and buffering incoming observations from discovery and host assessment collectors with strict provenance and timestamping.
5. **Vulnerability Identification (M11):** Correlates observed software products and versions against vulnerability databases (NVD API) to identify candidate security weaknesses.
6. **Unified Security Data Modeling (M8):** Canonical in-memory domain model representing assets, hosts, services, observations, evidence, findings, and attack transitions.
7. **Conditional Attack-Path Construction (M12):** Synthesizes correlated findings, network connectivity, and security conditions into discrete `AttackTransition` records.
8. **Graph-Based Analysis Engine:** The core discrete mathematics engine (derived from M1–M4), responsible for reachability, shortest paths, bounded simple paths, and structural criticality.
9. **Risk Evaluation Engine (M13):** Computes qualitative and quantitative risk metrics by combining asset criticality, path reachability, vulnerability severity (CVSS), and transition confidence.
10. **Defensive Mitigation Engine (M14):** Evaluates mitigation scenarios (firewall rules, patch application, service shutdown) by simulating their reachability impact against baseline attack paths.
11. **Reporting & Export Engine:** Renders deterministic JSON, human-readable text, structured HTML, and archival PDF assessment reports with full evidence traceability.
12. **Backend API Service (M15):** REST API (FastAPI) exposing assessment endpoints, triggering asynchronous analysis tasks, and managing stored results.
13. **Frontend Dashboard (M16):** Modern single-page web interface (React, TypeScript) featuring interactive graph visualizations (Cytoscape.js) and mitigation sandboxes.
14. **Data Persistence Layer (M15):** Relational storage (SQLite for local standalone use, PostgreSQL for multi-user deployment) managed via SQLAlchemy repositories.

### 6.3 Technology Direction Evaluation

| Technology | Proposed Role | Suitability & Limitations | Python 3.14 / OS Compatibility | Milestone | Recommendation |
|---|---|---|---|---|---|
| **Python** | Core Language | Excellent. High developer velocity, rich ecosystem, native standard library. | Native. Virtual environment `.venv` verified on Windows x64. | M1–M17 | **Retain as core language.** |
| **NetworkX** | Graph Algorithms | Good for reference algorithms, but slower than specialized C/Rust graph libraries. Overhead unnecessary for small graphs. | Pure Python; fully compatible with Python 3.14. | M12 (Eval) | **Defer.** Retain internal `DirectedGraph` for core analysis; evaluate NetworkX only if complex graph metrics (e.g., betweenness centrality) are needed. |
| **Nmap** | Network Discovery | Industry standard for port scanning and service detection. Requires local binary installation and elevated OS privileges for SYN scans. | Requires native `nmap.exe` on Windows. Subprocess wrapper must handle timeouts and missing binaries. | M9 | **Adopt behind strict adapter.** Wrap execution in `CollectionScope` validation. Never run without verified authorization. |
| **Scapy** | Packet Analysis | Extremely powerful, but requires Npcap on Windows and root/admin privileges. Can be unstable or trigger security alerts. | Requires Npcap driver on Windows. Heavy dependency footprint. | M9+ (Optional) | **Defer.** Initial discovery should use Nmap and OS sockets. Scapy is unnecessary for early milestones. |
| **psutil** | Host Inspection | Excellent cross-platform standard for process, CPU, memory, and network interface enumeration. | Fully compatible with Windows, Linux, and macOS. Requires C-extension compilation or binary wheels. | M10 | **Adopt in M10.** Ideal for authenticated local system assessment. |
| **NVD CVE API** | Vulnerability Intel | Official NIST vulnerability database. API 2.0 enforces strict rate limits (requires API key) and can experience downtime. | Pure HTTP REST API. Standard `urllib` or `httpx` client. | M11 | **Adopt with aggressive caching.** Implement local SQLite cache to prevent rate-limit throttling and handle offline operation. |
| **FastAPI** | Backend API | High performance, automatic OpenAPI documentation, asynchronous endpoint support. | Fully compatible with Python 3.14. Lightweight ASGI framework. | M15 | **Adopt in M15.** Keep web models strictly separated from internal domain entities. |
| **Pydantic** | Boundary Validation | Excellent for JSON schema generation, request validation, and API serialization. | Fully compatible (v2 core written in Rust). | M15 | **Adopt at API boundary in M15.** Do not force M8 core dataclasses to inherit from Pydantic `BaseModel`. |
| **SQLite** | Local Persistence | Zero-configuration, serverless, self-contained relational database. Ideal for standalone execution. | Standard library module `sqlite3`. Zero external dependencies. | M15 | **Adopt as default database in M15.** |
| **PostgreSQL** | Enterprise Database | Robust, concurrent, production-grade relational database for multi-user deployment. | Requires external server and driver (`psycopg3` or `asyncpg`). | M15+ | **Design persistence repository to support both SQLite and PostgreSQL.** |
| **SQLAlchemy** | ORM / Persistence | Industry-standard database toolkit. Provides clean repository abstractions and Alembic migrations. | Fully compatible with Python 3.14. | M15 | **Adopt in M15.** Confine to database repository modules; never leak ORM models into graph algorithms. |
| **React + TypeScript** | Frontend UI | Mature, type-safe, component-driven UI framework with massive ecosystem. | Node.js / NPM build toolchain. Runs in browser. | M16 | **Adopt in M16.** Build against versioned REST API. |
| **Cytoscape.js** | Graph Visualization | Industry standard for large-scale interactive graph visualization in browsers. Supports custom layouts. | Pure JavaScript / WebGL. Integrates cleanly with React. | M16 | **Adopt in M16.** Essential for interactive attack-path visualization. |
| **pytest** | Test Runner | Rich assertion rewriting, parameterized testing, fixture management, and plugin ecosystem. | Fully compatible. | M8+ | **Adopt pytest alongside standard unittest.** |
| **HTML / PDF Reports** | Archival Reporting | Essential for executive briefings and compliance archiving. | Jinja2 for HTML; WeasyPrint or Playwright for PDF generation. | M14 | **Adopt Jinja2 HTML in M14; evaluate headless PDF generation.** |

---

## 7. Unified Security Data Model (M8)

### 7.1 Design Principles and Epistemological Separation
A foundational flaw in many security tools is collapsing raw observation, analytical deduction, and hypothetical modeling into a single "vulnerability" record. The Unified Security Data Model enforces a strict four-level separation:

```text
[ Level 1: Observed Data ]   -> Concrete facts reported by collectors (e.g., "Port 22 open on 192.168.1.10").
[ Level 2: Correlated Data ] -> Resolved assets and services (e.g., "Host X runs OpenSSH 8.2p1").
[ Level 3: Finding ]         -> Analytical interpretation (e.g., "OpenSSH 8.2p1 matches CVE-2020-15778").
[ Level 4: Transition ]      -> Modeled graph relationship (e.g., "Host A can reach Host B via SSH exploit").
```

Under this hierarchy:
- A raw observation is not a finding.
- A finding is not an exploitable transition.
- A modeled transition in a graph does not imply a confirmed real-world compromise.

### 7.2 Systematic Evaluation of All 17 Candidate Entities

The prompt identifies seventeen candidate entities. Below is the systematic architectural evaluation for each entity against the required six criteria:

#### 1. `Assessment`
- **Purpose:** Represents the top-level assessment campaign, defining execution context, timestamps, operator, and authorization boundaries.
- **Attributes:** `record_id`, `assessment_id`, `name`, `status` (`planning`, `active`, `completed`, `archived`, `cancelled`; default: `active`), `authorization_scope`, `operator`, `created_at`, `completed_at`, `domain_schema_version`, `config`.
- **Relationships:** 1-to-many with `Asset`, `Observation`, `Evidence`, `Finding`, and `AttackTransition`.
- **Validation:** Must have non-empty ID; `completed_at >= created_at`; non-empty authorization scope.
- **Representation:** Separate top-level record (not in graph).
- **Placement:** Core domain model (M8).

#### 2. `Asset`
- **Purpose:** Abstract anchor for any addressable, evaluable entity in the target environment (hardware, VM, container, service).
- **Attributes:** `record_id`, `assessment_id`, `asset_type` (`host`, `service`, `subnetwork`), `display_name`, `criticality` (`low`, `medium`, `high`, `critical`; default: `medium`), `environment`, `tags`.
- **Relationships:** Parent of `Host` and `Service`; subject of `Observation` and `Finding`.
- **Validation:** Unique ID; valid `asset_type` and `criticality` enumerations.
- **Representation:** Projected as a graph `Node`.
- **Placement:** Core domain model (M8).

#### 3. `Host`
- **Purpose:** Represents a concrete physical or virtual compute system.
- **Attributes:** `record_id`, `assessment_id`, `asset_id` (foreign key to `Asset`), `hostname`, `platform_family` (`windows`, `linux`, `macos`, `embedded`, `unknown`), `os_summary`.
- **Relationships:** Child of `Asset`; 1-to-many with `Service` and `NetworkInterface`.
- **Validation:** Must reference valid `asset_id`; valid platform family.
- **Representation:** Projected as a graph `Node` (or composite node).
- **Placement:** Core domain model (M8).

#### 4. `NetworkInterface`
- **Purpose:** Represents a physical or virtual network adapter attached to a host.
- **Attributes:** `interface_id`, `host_id`, `mac_address`, `name`, `is_up`.
- **Relationships:** Many-to-1 with `Host`; 1-to-many with `IPAddress`.
- **Validation:** MAC address format validation; valid host reference.
- **Representation:** Attribute/record associated with `Host` (not a separate graph node).
- **Placement:** Extension model (M9/M10). In M8, represented as an observation value.

#### 5. `IPAddress`
- **Purpose:** Represents an IPv4 or IPv6 network address bound to an interface.
- **Attributes:** `ip_address`, `subnet_mask`, `version` (4 or 6), `is_routable`.
- **Relationships:** Belongs to `NetworkInterface` and `Host`.
- **Validation:** Standard IPv4/IPv6 syntax validation.
- **Representation:** Attribute on `Host` or observation value (not a graph node).
- **Placement:** Extension model (M9). In M8, stored as an observation payload.

#### 6. `OperatingSystem`
- **Purpose:** Captures detailed OS distribution, kernel version, build number, and patch level.
- **Attributes:** `vendor`, `product`, `version`, `build`, `cpe23`, `kernel`.
- **Relationships:** 1-to-1 with `Host`.
- **Validation:** Non-empty vendor/product; valid CPE syntax if present.
- **Representation:** Structured metadata record attached to `Host`.
- **Placement:** Extension model (M10). In M8, stored as an observation payload.

#### 7. `Service`
- **Purpose:** Represents a software daemon or network endpoint running on a host and listening on a network port.
- **Attributes:** `record_id`, `assessment_id`, `asset_id` (foreign key to `Asset`), `host_id` (foreign key to `Host`), `service_name`, `protocol` (`tcp`, `udp`), `port_number`, `product`, `version`.
- **Relationships:** Child of `Host`; has its own `Asset` identity; target of network `AttackTransition`.
- **Validation:** Valid `asset_id` and `host_id`; port between 1 and 65535; protocol in `tcp`/`udp`.
- **Representation:** Projected as a graph `Node` (service granularity) or aggregated into `Host`.
- **Placement:** Core domain model (M8).

#### 8. `Port`
- **Purpose:** Transport-layer port identifier.
- **Attributes:** `number`, `protocol` (`tcp`, `udp`), `state` (`open`, `closed`, `filtered`).
- **Relationships:** Part of `Service` or `NetworkInterface`.
- **Validation:** Integer 1–65535.
- **Representation:** Embedded attribute of `Service`.
- **Placement:** Integration attribute (M9). Not a standalone entity.

#### 9. `Software`
- **Purpose:** Application, package, or library installed on a host.
- **Attributes:** `name`, `vendor`, `version`, `architecture`, `install_path`, `cpe23`.
- **Relationships:** Many-to-1 with `Host`; subject of `Finding`.
- **Validation:** Non-empty name and version.
- **Representation:** Separate record linked to `Host` and `Finding`.
- **Placement:** Extension model (M10). In M8, captured via `Observation`.

#### 10. `Vulnerability`
- **Purpose:** Industry advisory reference (e.g., CVE record, CVSS scores, known exploits).
- **Attributes:** `cve_id`, `cvss_score`, `cvss_vector`, `cwe_ids`, `description`, `published_date`.
- **Relationships:** Referenced by `Finding`.
- **Validation:** Valid CVE pattern `CVE-\d{4}-\d{4,}`.
- **Representation:** External intelligence catalog record.
- **Placement:** Extension model (M11). In M8, referenced by string identifier.

#### 11. `Weakness`
- **Purpose:** Structural or architectural defect (e.g., CWE category, missing firewall rule).
- **Attributes:** `cwe_id`, `title`, `description`.
- **Relationships:** Referenced by `Finding` and `AttackTransition`.
- **Validation:** Valid CWE identifier `CWE-\d+`.
- **Representation:** Attribute on `Finding` or `AttackTransition`.
- **Placement:** Core domain attribute (M8).

#### 12. `Evidence`
- **Purpose:** Immutable pointer to supporting source data (log excerpt, Nmap XML output, banner text, screenshot hash).
- **Attributes:** `evidence_id`, `assessment_id`, `source_type`, `collected_at`, `digest`, `content_ref`, `retention_class`.
- **Relationships:** 1-to-many with `Observation` and `Finding`.
- **Validation:** Valid SHA-256 digest; UTC timestamp; non-empty reference.
- **Representation:** Separate metadata record.
- **Placement:** Core domain model (M8).

#### 13. `CredentialContext`
- **Purpose:** Represents an authorization context (e.g., "Domain User", "Root", "SSH Keypair X") required to pass a transition.
- **Attributes:** `context_id`, `identity_label`, `privilege_level`, `credential_type`.
- **Relationships:** Bound to `SecurityCondition` and `AttackTransition`.
- **Validation:** Must **never** store cleartext passwords, private keys, or raw secrets.
- **Representation:** Referenced condition identifier in the graph.
- **Placement:** Core domain model (M8).

#### 14. `SecurityCondition`
- **Purpose:** Propositional logic expression governing edge passability.
- **Attributes:** `condition_id`, `expression_str`, `required_variables`, `description`.
- **Relationships:** Associated with `AttackTransition`.
- **Validation:** Validated via `conditions.validate_condition_syntax()`.
- **Representation:** Compiled string / AST evaluated on graph edge.
- **Placement:** Core domain model (M8/M7 bridge).

#### 15. `AttackTransition`
- **Purpose:** Modeled directed step representing how an attacker moves from one asset/service to another.
- **Attributes:** `transition_id`, `assessment_id`, `source_asset_id`, `target_asset_id`, `label`, `condition`, `weakness`, `evidence_type`, `evaluation_status`, `verification_status`, `confidence`, `finding_ids`, `evidence_ids`.
- **Relationships:** Connects two `Asset` instances; references `Finding`, `Evidence`, and `SecurityCondition`.
- **Validation:** Source and target must exist; stable unique `transition_id`.
- **Representation:** Projected as a directed graph `Edge` (with transition ID tracking).
- **Placement:** Core domain model (M8).

#### 16. `ProtectedTarget`
- **Purpose:** Identifies an asset designated as high-value/sensitive (e.g., Domain Controller, Database).
- **Attributes:** `asset_id`, `target_label`, `sensitivity_level`.
- **Relationships:** 1-to-1 with `Asset`.
- **Validation:** Must reference existing `Asset`.
- **Representation:** Role / flag on graph `Node` (`is_protected_target=True`).
- **Placement:** Core domain attribute (M8).

#### 17. `Finding`
- **Purpose:** Verified or inferred security conclusion resulting from analyzing observations.
- **Attributes:** `finding_id`, `assessment_id`, `subject_asset_ids`, `title`, `description`, `severity`, `confidence`, `verification_status`, `observation_ids`, `evidence_ids`, `created_at`.
- **Relationships:** Synthesized from `Observation` records; motivates `AttackTransition` records.
- **Validation:** Must reference at least one subject asset; valid status enums.
- **Representation:** Separate record (links to graph transitions).
- **Placement:** Core domain model (M8).

### 7.3 Entity Selection for Milestone 8
To prevent over-engineering, M8 defines **eight first-class core entities**:
1. `Assessment`
2. `Asset`
3. `Host`
4. `Service`
5. `Observation`
6. `Evidence`
7. `Finding`
8. `AttackTransition`

The remaining entities (`NetworkInterface`, `IPAddress`, `OperatingSystem`, `Port`, `Software`, `Vulnerability`) are modeled as structured observation payloads or future extension records, avoiding unnecessary complexity before discovery collectors exist.

### 7.4 Orthogonal Status and Confidence Model
Status and confidence fields must never be conflated. Four orthogonal dimensions are strictly enforced:

| Dimension | Type / Allowed Values | Entity Application | Semantic Definition |
|---|---|---|---|
| **Evidence Type** | `observed`, `inferred`, `modeled` | `Observation`, `Finding`, `AttackTransition` | Origin of the data: directly collected, derived via rules, or hypothesized for analysis. |
| **Transition Evaluation Status** | `not_evaluated`, `conditions_satisfied`, `conditions_not_satisfied`, `evaluation_incomplete` | `AttackTransition` | Operational status of the transition's Boolean condition under the active scenario context. |
| **Verification Status** | `unverified`, `verified`, `rejected` | `Finding`, `AttackTransition` | Whether the weakness/exploit was verified through controlled, authorized active testing. |
| **Confidence Level** | `low`, `medium`, `high`, `unknown` | `Observation`, `Finding`, `AttackTransition` | Degree of certainty in the factual accuracy of the observation or finding. |

> [!IMPORTANT]
> **Safety Invariant:** High confidence in an observation (e.g., "99% confident host runs Apache 2.4.49") does **not** make a finding verified. A finding remains `unverified` unless explicitly confirmed by authorized testing.

### 7.5 Evidence Availability and Conflict Resolution Policy

In realistic cybersecurity environments, supporting evidence may be missing from an ingestion batch, offline in remote cold storage, or contradictory across scanning tools. The architecture establishes a clear, minimal three-tier distinction:

1. **Missing Evidence Reference (Referential Integrity Violation):**
   - **Condition:** An `Observation` or `Finding` references an `evidence_id` that is not present in the assessment's evidence catalog.
   - **Handling:** Rejected during validation (`validate_security_records()` raises `ValueError`). Dangling foreign-key references are forbidden.
   - **Epistemological Meaning:** Missing evidence records indicate corrupted or incomplete ingestion manifests; they must **never** be silently interpreted as proof that a finding or observation is false.

2. **Unavailable Backing Artifact (External Disconnection):**
   - **Condition:** An `Evidence` record exists with valid metadata (`digest`, `source_type`, `collected_at`), but the physical file or stream pointed to by `content_ref` cannot be accessed (e.g. offline execution, air-gapped environment, archived log).
   - **Handling:** The in-memory `Evidence` entity remains fully valid. The analyzer strictly maintains offline operation (NFR-2) and does not perform runtime filesystem or network probing.
   - **Epistemological Meaning:** An unavailable external file does not invalidate the analytical finding. The finding maintains its asserted confidence and verification status without degradation.

3. **Conflicting Observations or Artifacts (Multi-Source Disagreement):**
   - **Condition:** Two or more collectors report contradictory facts for the same asset or service (e.g., banner grabbing reports OpenSSH 8.2 while vulnerability scanning reports OpenSSH 8.9; or port probe disagreement).
   - **Handling:** All contradictory `Observation` records are preserved as first-class, distinct entities in the data model. Disagreements are not silently averaged, overwritten, or discarded.
   - A `Finding` synthesizing the target asset may reference multiple conflicting observations (`supporting_observation_ids=(obs1_id, obs2_id)`). Contradictory evidence does **not** automatically reject a Finding or raise a validation exception. Instead, the finding remains `unverified` with explicit transparency for human analyst triage.
   - **Epistemological Meaning:** Evidentiary dissent is preserved for auditability rather than forcing premature or artificial consensus.

### 7.6 Entity-Relationship Model

```mermaid
erDiagram
    ASSESSMENT ||--o{ ASSET : owns
    ASSESSMENT ||--o{ OBSERVATION : records
    ASSESSMENT ||--o{ EVIDENCE : retains
    ASSESSMENT ||--o{ FINDING : generates
    ASSESSMENT ||--o{ ATTACK_TRANSITION : defines
    
    ASSET ||--o| HOST : "specializes to"
    ASSET ||--o| SERVICE : "specializes to"
    HOST ||--o{ SERVICE : hosts
    
    ASSET ||--o{ OBSERVATION : "subject of"
    EVIDENCE ||--o{ OBSERVATION : supports
    
    OBSERVATION ||--o{ FINDING : "synthesized into"
    EVIDENCE ||--o{ FINDING : substantiates
    
    FINDING ||--o{ ATTACK_TRANSITION : motivates
    ASSET ||--o{ ATTACK_TRANSITION : "source endpoint"
    ASSET ||--o{ ATTACK_TRANSITION : "target endpoint"
```

---

## 8. Integration Strategy with Existing Graph Engine

### 8.1 Non-Destructive Projection Architecture
The existing M1–M7 graph algorithms are stable, well-tested, and mathematically clean. M8 must **not** rewrite `DirectedGraph`, `Node`, or `Edge`. Instead, M8 introduces a **Graph Projection Layer** that maps rich security records into graph primitives:

```mermaid
flowchart LR
    subgraph Domain Model (M8)
        Ass[Asset / Host / Service]
        Trans[AttackTransition]
    end

    subgraph Projection Adapter
        Proj[GraphProjection Adapter]
    end

    subgraph Analytical Engine (M1-M7)
        GNode[Node]
        GEdge[Edge]
        DGraph[DirectedGraph]
    end

    Ass -->|Project Node| Proj
    Trans -->|Project Edge| Proj
    Proj --> GNode
    Proj --> GEdge
    GNode --> DGraph
    GEdge --> DGraph
```

### 8.2 Graph Projection Contract
The `GraphProjection` adapter maintains bijective mapping dictionaries:
- `node_to_asset: dict[str, str]` (Graph Node ID $\rightarrow$ Asset Record ID)
- `edge_to_transition: dict[tuple[str, str], str]` (Endpoint Pair $\rightarrow$ Transition ID)
- `transition_to_edge: dict[str, tuple[str, str]]` (Transition ID $\rightarrow$ Endpoint Pair)
- `transition_evidence: dict[str, tuple[str, ...]]` (Transition ID $\rightarrow$ Supporting Evidence IDs)

### 8.3 Resolving the Parallel-Edge Dilemma
Because `DirectedGraph` stores edges in `dict[tuple[str, str], Edge]`, inserting two transitions between the same endpoints causes a collision. M8 adopts the following policy:
1. **M8 Stable Contract:** `AttackTransition` assigns every transition a unique, immutable `transition_id` (e.g., `trans-550e8400-e29b-41d4-a716-446655440000`).
2. **M8 Detection & Warning:** When projecting into the current `DirectedGraph`, if two transitions share the same `(source, target)`, the projection adapter records an explicit `ProjectionCollisionWarning` and selects the transition with higher criticality or lower prerequisite requirements, preserving evidence links.
3. **M8.5 Work Item:** Under sub-milestone M8.5, a multigraph-compatible storage backend (`MultiDirectedGraph`) is implemented to allow multiple distinct transition edges between the same endpoints without breaking simple graph consumers.

### 8.4 Schema Versioning Decoupling
To eliminate the version confusion confirmed in Finding 2, the platform separates schema envelopes:

```json
{
  "$schema": "https://schema.attackpathanalyzer.org/v2/assessment-report.json",
  "report_schema_version": "2.0",
  "input_schema_version": "1.1",
  "domain_schema_version": "1.0",
  "assessment_id": "asm-20261105-01",
  "title": "Production DMZ Security Assessment",
  "verification_status": "unverified",
  "simulation_disclaimer": "All attack paths are modeled and unverified.",
  "projected_graph_summary": {
    "node_count": 12,
    "edge_count": 18
  },
  "transitions": [
    {
      "transition_id": "trans-001",
      "source_asset_id": "asset-host-web01",
      "target_asset_id": "asset-host-db01",
      "label": "Lateral move via compromised MySQL credentials",
      "condition": "db_creds_known and not ip_whitelisted",
      "weakness": "CWE-287",
      "evidence_type": "modeled",
      "evaluation_status": "conditions_satisfied",
      "verification_status": "unverified",
      "confidence": "high",
      "evidence_ids": ["evi-nmap-01", "evi-psutil-04"]
    }
  ]
}
```

---

## 9. Detailed M8 Specification

### 9.1 Objective and Scope
- **Objective:** Design, implement, validate, and document a unified, source-neutral security data model and graph projection adapter that represents real-world assets, services, observations, evidence, findings, and conditional attack transitions without breaking existing M1–M7 capabilities.
- **In-Scope:**
  - Core dataclasses: `Assessment`, `Asset`, `Host`, `Service`, `Observation`, `Evidence`, `Finding`, `AttackTransition`.
  - Orthogonal status enumerations (`EvidenceType`, `TransitionEvaluationStatus`, `VerificationStatus`, `ConfidenceLevel`).
  - Validation engine enforcing referential integrity, UUID formats, UTC timestamps, and safety boundaries.
  - Deterministic serialization (JSON) with explicit schema versioning.
  - Graph projection adapter (`GraphProjection`) translating domain records to `Node`, `Edge`, and `DirectedGraph`.
  - Comprehensive unit and integration test suite.
- **Out-of-Scope:**
  - Live network scanning or active socket connections.
  - Subprocess execution of external binaries (`nmap`, `scapy`).
  - Web backend frameworks (FastAPI) or database persistence (SQLAlchemy, PostgreSQL).
  - Web UI or graphical dashboards.
  - Automated exploitation or proof-of-concept payload execution.

### 9.2 Functional Requirements

| ID | Requirement Statement |
|---|---|
| **FR-1** | The model shall generate stable, immutable opaque identifiers (UUIDv4) for all core entities. |
| **FR-2** | Every child entity (`Asset`, `Host`, `Service`, `Observation`, `Evidence`, `Finding`, `AttackTransition`) shall reference an owning `assessment_id`. |
| **FR-3** | `Host` and `Service` records shall each maintain an explicit 1-to-1 relationship with a backing `Asset` record. |
| **FR-4** | `Service` records shall explicitly reference an owning `host_id`. Multiple services per host must be supported. |
| **FR-5** | `Observation` records shall capture source provenance, collection mode (authenticated/unauthenticated), UTC timestamps, and references to supporting `Evidence` records. |
| **FR-6** | `Finding` records shall synthesize one or more `Observation` records and reference supporting `Evidence` records. |
| **FR-7** | `AttackTransition` records shall maintain stable `transition_id`s, source/target asset references, condition strings, weakness tags, and references to supporting findings. |
| **FR-8** | Status dimensions (`EvidenceType`, `TransitionEvaluationStatus`, `VerificationStatus`, `ConfidenceLevel`) shall be strictly orthogonal. |
| **FR-9** | No entity shall accept, store, or serialize plaintext passwords, private keys, or raw credential secrets. |
| **FR-10** | The model shall provide deterministic JSON serialization with sorted keys and normalized UTC timestamps. |
| **FR-11** | The `GraphProjection` adapter shall map domain assets to `Node`s and transitions to `Edge`s while preserving M1–M7 behavior. |
| **FR-12** | The projection adapter shall detect and warn on parallel edge collisions when projecting into `DirectedGraph`. |
| **FR-13** | Input, domain, and report schema versions shall be tracked independently. |
| **FR-14** | Ingestion from legacy Schema 1.0 and 1.1 JSON files shall continue to function without modification. |

### 9.3 Non-Functional Requirements
- **NFR-1 (Determinism):** Serialization and query operations must produce identical outputs for identical inputs.
- **NFR-2 (Safety):** Strictly offline. Zero network socket or subprocess calls.
- **NFR-3 (Validation Rigor):** Invalid references, corrupted UUIDs, or negative port numbers must raise informative `ValueError` or `TypeError` exceptions.
- **NFR-4 (Performance):** Instantiation and validation of 1,000 core records must complete in under 50 milliseconds.
- **NFR-5 (Testability):** 100% branch test coverage across all domain dataclasses and validators.
- **NFR-6 (Backward Compatibility):** All 317 existing M1–M7 tests must continue to pass without modification.

### 9.4 Proposed Module and Directory Structure

```text
src/attack_path_analyzer/
├── models.py                   # Preserved M1 Node & Edge models
├── graph.py                    # Preserved M1 DirectedGraph
├── traversal.py                # Preserved M2 Traversals & Simple Paths
├── analysis.py                 # Preserved M3 Criticality Analysis
├── mitigation.py               # Preserved M4 Mitigation Simulation
├── reporting.py                # Preserved M5 Reporting (with adapter hooks)
├── loader.py                   # Preserved M6 Ingestion Loader
├── pipeline.py                 # Preserved M6 Orchestration Pipeline
├── conditions.py               # Preserved M7 AST Condition Evaluator
│
├── security_models.py          # NEW: Core M8 domain dataclasses and enums
├── security_validation.py      # NEW: Cross-entity referential integrity validators
├── security_serialization.py   # NEW: Canonical deterministic JSON serialization
└── graph_projection.py         # NEW: Domain-to-graph projection adapter
```

### 9.5 Core Data Structures and Interfaces

```python
"""M8 Security Models: Core domain records and value types."""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping, Protocol

class EvidenceType(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    MODELED = "modeled"

class TransitionEvaluationStatus(str, Enum):
    NOT_EVALUATED = "not_evaluated"
    CONDITIONS_SATISFIED = "conditions_satisfied"
    CONDITIONS_NOT_SATISFIED = "conditions_not_satisfied"
    EVALUATION_INCOMPLETE = "evaluation_incomplete"

class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    REJECTED = "rejected"

class ConfidenceLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"

class AuthenticationMode(str, Enum):
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"
    UNKNOWN = "unknown"

@dataclass(frozen=True, slots=True)
class SecurityRecord(Protocol):
    record_id: str
    assessment_id: str
    domain_schema_version: str

@dataclass(frozen=True, slots=True)
class Assessment:
    record_id: str
    name: str
    authorization_scope: tuple[str, ...]
    operator: str
    created_at: datetime
    domain_schema_version: str = "1.0"
    completed_at: datetime | None = None
    status: str = "active"  # "planning", "active", "completed", "archived", "cancelled"
    config: Mapping[str, Any] = field(default_factory=dict)

    @property
    def assessment_id(self) -> str:
        return self.record_id

@dataclass(frozen=True, slots=True)
class Asset:
    record_id: str
    assessment_id: str
    asset_type: str  # "host", "service", "subnetwork"
    display_name: str
    criticality: str = "medium"  # "low", "medium", "high", "critical"
    domain_schema_version: str = "1.0"
    environment: str = "production"
    tags: tuple[str, ...] = ()

@dataclass(frozen=True, slots=True)
class Host:
    record_id: str
    assessment_id: str
    asset_id: str
    hostname: str
    platform_family: str = "unknown"  # "windows", "linux", "macos", "unknown"
    domain_schema_version: str = "1.0"
    os_summary: str | None = None

@dataclass(frozen=True, slots=True)
class Service:
    record_id: str
    assessment_id: str
    asset_id: str
    host_id: str
    service_name: str
    protocol: str  # "tcp", "udp"
    port_number: int
    domain_schema_version: str = "1.0"
    product: str | None = None
    version: str | None = None

@dataclass(frozen=True, slots=True)
class Observation:
    observation_id: str
    assessment_id: str
    asset_id: str
    observation_type: str
    observed_value: Any
    provenance_source: str
    collected_at: datetime
    authentication_mode: AuthenticationMode
    confidence: ConfidenceLevel
    evidence_ids: tuple[str, ...] = ()
    domain_schema_version: str = "1.0"

@dataclass(frozen=True, slots=True)
class Evidence:
    evidence_id: str
    assessment_id: str
    source_type: str
    collected_at: datetime
    digest: str  # SHA-256
    content_ref: str
    retention_class: str = "standard"
    excerpt: str | None = None
    domain_schema_version: str = "1.0"

    @property
    def record_id(self) -> str:
        return self.evidence_id

@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    assessment_id: str
    subject_asset_ids: tuple[str, ...]
    title: str
    explanation: str
    evidence_type: EvidenceType
    confidence: ConfidenceLevel
    verification_status: VerificationStatus
    created_at: datetime
    supporting_observation_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    severity: str = "medium"
    finding_type: str = "weakness"
    domain_schema_version: str = "1.0"

    @property
    def record_id(self) -> str:
        return self.finding_id

@dataclass(frozen=True, slots=True)
class AttackTransition:
    transition_id: str
    assessment_id: str
    source_asset_id: str
    target_asset_id: str
    label: str
    condition: str | None = None
    weakness: str | None = None
    evidence_type: EvidenceType = EvidenceType.MODELED
    evaluation_status: TransitionEvaluationStatus = TransitionEvaluationStatus.NOT_EVALUATED
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    finding_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    domain_schema_version: str = "1.0"
```

---

## 10. M8 Sub-Milestones and Implementation Sequence

To ensure manageable implementation phases and avoid monolithic merges, Milestone 8 is divided into six logical sub-milestones:

```mermaid
flowchart LR
    M81[M8.1: Vocabulary & Enums] --> M82[M8.2: Core Entities]
    M82 --> M83[M8.3: Evidence & Findings]
    M83 --> M84[M8.4: Attack Transitions]
    M82 --> M86A[M8.6A: Serializer & Contract]
    M84 --> M85[M8.5: Graph Projection & Multigraph Plan]
    M85 --> M86B[M8.6B: Integration & Lineage]
    M86A --> M86B
```

### M8.1 — Domain Vocabulary, Enums, and Core Value Objects
- **Objective:** Establish typed enums, immutable value records, and status definitions.
- **Interacting Modules:** `models.py` (reference).
- **Deliverables:** `EvidenceType`, `TransitionEvaluationStatus`, `VerificationStatus`, `ConfidenceLevel`, `AuthenticationMode`.
- **Tests Required:** Enum round-trip serialization, value immutability, invalid string rejection.
- **Exit Condition:** Enums and value types pass 100% unit tests.

### M8.2 — Asset, Host, Service, and Observation Models
- **Objective:** Implement core identity records and observation capture.
- **Interacting Modules:** M8.1 enums.
- **Deliverables:** `Assessment`, `Asset`, `Host`, `Service`, `Observation` dataclasses with referential validation.
- **Tests Required:** Multi-service host registration, duplicate ID rejection, invalid port range tests, UTC timestamp validation.
- **Exit Condition:** Fixture with 1 host, 3 services, and 5 observations validates cleanly.

### M8.3 — Evidence and Finding Models
- **Objective:** Implement provenance artifacts and analytical conclusions.
- **Interacting Modules:** M8.1, M8.2.
- **Deliverables:** `Evidence`, `Finding` dataclasses and cross-record validators.
- **Tests Required:** Many-to-many observation-finding linkage, missing evidence handling, independent verification status tests.
- **Exit Condition:** Verified finding referencing multiple observations and evidence passes validation.

### M8.4 — AttackTransition and Condition Integration
- **Objective:** Model discrete transitions and bind M7 Boolean conditions.
- **Interacting Modules:** `conditions.py`, M8.1–M8.3.
- **Deliverables:** `AttackTransition` model and condition compatibility adapter.
- **Tests Required:** Transition validation, condition AST binding, status non-interchangeability.
- **Exit Condition:** Attack transitions with Boolean conditions evaluate correctly under scenario contexts.

### M8.5 — Graph Projection and Multigraph Compatibility
- **Objective:** Bridge domain records to `DirectedGraph` and design multigraph capability.
- **Interacting Modules:** `graph.py`, `models.py`, `graph_projection.py`.
- **Deliverables:** `GraphProjection` adapter class, parallel-edge collision detector, `MultiDirectedGraph` engineering design.
- **Tests Required:** Projection of assets to `Node`s, projection of transitions to `Edge`s, collision warning generation on parallel transitions.
- **Exit Condition:** Existing M1–M4 algorithms execute successfully on a projected graph.

### M8.6A — Canonical Serialization and Contract Stabilization
- **Objective:** Implement deterministic JSON serialization for ingestion by M9/M10 collectors.
- **Interacting Modules:** M8.1–M8.4.
- **Deliverables:** `security_serialization.py` implementing canonical JSON dumping and schema validation.
- **Tests Required:** Byte-for-byte serialization determinism, schema version validation, secret leakage prevention.
- **Exit Condition:** Serialized assessment documents pass schema validation round-trips.

### M8.6B — Graph/Report Integration, Schema Lineage, and Final Acceptance
- **Objective:** Connect projection to `pipeline.py` and `reporting.py`, complete documentation.
- **Interacting Modules:** `pipeline.py`, `reporting.py`, `loader.py`.
- **Deliverables:** Updated report adapter reflecting M7 metadata and multi-schema versioning.
- **Tests Required:** Full regression suite (all 317 existing tests + new M8 tests), metadata preservation tests.
- **Exit Condition:** 100% test pass rate across entire repository; clean architecture review deliverable.

---

## 11. Revised M8–M17 Roadmap

### 11.1 Critical Review of the Proposed Roadmap
The provisional roadmap proposed in the project context requires four critical adjustments:
1. **Premature Attack-Path Integration in M12:** The provisional roadmap placed attack-path integration (M12) before risk assessment (M13). However, constructing realistic attack transitions requires correlated findings from M11. This ordering is correct, but M12 must depend on the multigraph work item (M8.5) to avoid dropping parallel transitions.
2. **Decoupling Collection from Graph Algorithms:** Network discovery (M9) and host assessment (M10) must produce normalized `Observation` records, not raw graph edges. They can be developed in parallel once M8.2/M8.6A stabilize.
3. **Vulnerability Feeds Before Real-World Paths:** Real-world transitions cannot be generated without vulnerability intelligence (M11). M11 must precede M12.
4. **Backend/Frontend Delivery Timing:** M15 (FastAPI/Persistence) and M16 (React/Cytoscape) must consume stable reporting schemas from M13/M14, not define them.

### 11.2 Revised Milestone Specifications

| Milestone | Title | Primary Responsibility | Input Contract | Output Contract | Target Scope |
|---|---|---|---|---|---|
| **M8** | Unified Security Data Model | Canonical domain models, orthogonal statuses, graph projection adapter | Legacy JSON or dict | In-memory `SecurityRecord`s & `GraphProjection` | Pure domain contracts (Standard Library) |
| **M9** | Network Discovery Adapters | Controlled Nmap probing, port scanning, service detection | Authorized IP/CIDR scope | Normalized network `Observation`s | Passive / active network observation |
| **M10** | Individual System Assessment | Local host inventory, OS details, packages via `psutil` | Local or SSH scope | Normalized host/service `Observation`s | Windows, Linux, macOS host collectors |
| **M11** | Vulnerability Identification | Advisory matching, NVD API correlation, finding derivation | Software observations | Correlated `Finding`s & `Weakness`es | Local SQLite cache + NVD API 2.0 |
| **M12** | Attack-Path Integration | Synthesizing findings and conditions into discrete transitions | Correlated findings | Multigraph `AttackTransition`s | Multigraph-capable traversal engine |
| **M13** | Risk Assessment & Scoring | Quantitative & qualitative risk metrics (CVSS, path length, asset tier) | Attack paths + asset tiers | Risk-weighted reports | Risk prioritization matrix |
| **M14** | Mitigation & Validation | Simulating patch and firewall effects; generating remediation guidance | Modeled attack paths | Comparative remediation report | Non-destructive mitigation validation |
| **M15** | Persistence & Backend API | SQLite/PostgreSQL persistence via SQLAlchemy; REST endpoints | Client HTTP requests | JSON API responses | FastAPI asynchronous service |
| **M16** | Frontend Dashboard | Interactive visualization of topologies and paths via Cytoscape.js | REST API endpoints | Browser UI | React + TypeScript SPA |
| **M17** | End-to-End Validation | Integration testing, security audit, benchmarking, evaluation | Full assessment workflow | Academic evaluation report | Production academic prototype |

---

## 12. Dependency Map

### 12.1 Milestone Dependency Architecture

```mermaid
flowchart TD
    subgraph Foundation
        M1M7[M1–M7 Discrete Graph Foundation]
    end

    subgraph Data Contract Layer
        M8Core[M8.1–M8.4, M8.6A: Core Models & Serializer]
        M8Proj[M8.5, M8.6B: Graph Projection & Multigraph]
    end

    subgraph Collection Layer (Parallelizable)
        M9[M9: Network Discovery / Nmap]
        M10[M10: Host Assessment / psutil]
    end

    subgraph Correlation & Synthesis Layer
        M11[M11: Vulnerability Intel / NVD]
        M12[M12: Real-World Transition Synthesis]
    end

    subgraph Analytical & Mitigation Layer
        M13[M13: Risk Assessment Engine]
        M14[M14: Mitigation & Remediation]
    end

    subgraph Delivery & Persistence Layer
        M15[M15: Backend API & SQLite/Postgres Persistence]
        M16[M16: React + Cytoscape.js Dashboard]
        M17[M17: End-to-End System Validation]
    end

    M1M7 --> M8Core
    M8Core --> M8Proj
    M8Core --> M9
    M8Core --> M10
    M9 --> M11
    M10 --> M11
    M11 --> M12
    M8Proj --> M12
    M12 --> M13
    M13 --> M14
    M12 --> M15
    M13 --> M15
    M14 --> M15
    M15 --> M16
    M16 --> M17
    M14 --> M17
```

### 12.2 Critical Path and Parallel Opportunities
- **Independent Parallel Streams:** M9 (Network Discovery) and M10 (Host Assessment) can be developed completely in parallel as soon as M8.2 and M8.6A freeze the `Observation`, `Host`, and `Service` contracts. Neither depends on the graph projection or multigraph engine.
- **Strict Sequencing Requirements:**
  - M8.6A must precede M9/M10 to ensure collectors emit valid JSON.
  - M11 (Vulnerability Intelligence) must precede M12 (Transition Synthesis) because attack transitions require weakness/vulnerability findings to establish conditions.
  - M12 must precede M13 (Risk) and M14 (Mitigation).
  - M15 (API/Persistence) requires stable report and transition schemas from M12–M14.
  - M16 (Dashboard) requires API contracts from M15.

---

## 13. Technical Risks and Design Decisions

### 13.1 Key Architectural Decisions Requiring Approval

1. **Parallel Edge Resolution (Multigraph):**  
   *Decision:* Transition identity will be anchored on `transition_id`. A multigraph engine (`MultiDirectedGraph`) will be scheduled under M8.5/M12. In the interim, M8 graph projection will warn and select the primary transition upon endpoint collision.
2. **Graph Projection Granularity:**  
   *Decision:* The default graph projection will project `Asset`s representing `Host`s as vertices, with incoming/outgoing transitions directed between hosts, annotated by target `Service`. An optional "Detailed Service Projection" mode will project individual services as nodes for intra-host privilege analysis.
3. **Verification Authority:**  
   *Decision:* Only explicit, authorized active testing modules or an authenticated human operator can transition a finding from `unverified` to `verified`. Automated graph analysis can never alter verification status.
4. **Credential and Secret Storage Policy:**  
   *Decision:* The platform strictly forbids storing cleartext passwords, hashes, private keys, or API tokens. Assessment scopes reference authentication contexts by label/ID (e.g., `auth_ctx_ssh_admin`), and collectors resolve credentials securely from environment variables or OS keyrings at runtime.
5. **Recursion Refactoring Strategy:**  
   *Decision:* Rather than increasing `sys.setrecursionlimit()`, `dfs_traversal` and `find_simple_paths` will be rewritten using explicit heap-allocated stacks during M8.5 to provide unbounded topological scalability.

### 13.2 Technical Risk Matrix

| Risk ID | Description | Severity | Likelihood | Impact | Mitigation Strategy |
|---|---|---|---|---|---|
| **R-1** | NVD API Rate Limiting / Outage | High | High | M11 correlation fails or stalls | Implement local SQLite cache with automatic TTL; support offline NIST JSON data feeds. |
| **R-2** | Subprocess Hang on Nmap Probing | High | Medium | Scanner locks up assessment pipeline | Enforce strict timeouts on subprocess execution; capture stdout/stderr incrementally. |
| **R-3** | Unauthorized Target Scanning | Critical | Low | Legal/ethical liability; network disruption | Enforce strict `CollectionScope` IP validation before every network action; reject out-of-scope targets. |
| **R-4** | Combinatorial Path Explosion | Medium | High | Out-of-memory or freezing on dense graphs | Maintain strict `max_paths` and `max_depth` limits; report truncation warnings clearly. |
| **R-5** | Platform Differences (Win/Linux/Mac) | Medium | Medium | Collector code breaks on different OS | Abstract host collectors behind OS-neutral protocols; use `psutil` cross-platform core. |
| **R-6** | Memory Growth on Repeated Graph Cloning | Medium | Medium | Degraded performance on large assessments | Replace `graph.copy()` in criticality analysis with masked traversal during M8.5. |

---

## 14. Academic Review Readiness (December 2026 Milestone)

### 14.1 Scope Boundaries for Academic Review
For the upcoming academic review in early December 2026, the project must present a **rigorous, truthful, and scientifically bounded demonstration**. It must not over-claim capabilities or pretend to be a finished commercial vulnerability management suite.

The academic presentation must emphasize:
1. **Discrete Mathematics Grounding:** Directed graph theory, BFS level-synchronous reachability, simple path enumeration without vertex repetition, bridge/critical cut-vertex detection, and propositional Boolean transition logic.
2. **Epistemological Integrity:** Transparently demonstrating the distinction between observed data, inferred findings, modeled transitions, and verified vulnerabilities.
3. **Reproducibility:** A fully deterministic assessment pipeline that yields identical results and reports for identical input models.

### 14.2 December 2026 Demonstration Scenario
A compelling, verified demonstration scenario will feature:
- An offline, simulated enterprise network fixture (`dmz_corporate_assessment.json`).
- A DMZ Web Server hosting two distinct services: an HTTP portal and an SSH management port.
- Two distinct observations captured for the web server (one unauthenticated banner observation, one authenticated configuration observation).
- An inferred finding identifying an unpatched OpenSSL weakness (`CWE-310`).
- A conditional attack transition leading from the External Entry Point to the Web Server, requiring condition `external_access_enabled`.
- A second conditional attack transition leading from the Web Server to an Internal Database, requiring condition `db_port_open and vpn_active`.
- Execution of the analysis pipeline demonstrating:
  1. Target reachability under baseline conditions.
  2. Shortest-path calculation.
  3. Bounded simple-path enumeration with explicit depth metrics.
  4. Identification of the Web Server as a critical intermediate vertex.
  5. Simulation of a defensive mitigation (disabling `external_access_enabled` via a simulated firewall rule), proving mathematically that reachable protected targets drop to zero.
  6. Generation of deterministic JSON and formatted plain-text reports containing mandatory simulation disclaimers.
- **Honest Limitation Disclosure:** Demonstrating the recursion-depth boundary and explaining the planned M8.5 iterative stack refactoring.

---

## 15. Final Recommendations

1. **Approve Milestone 8 as a Data Contract Milestone:**  
   Focus M8 strictly on core data structures, referential integrity, orthogonal statuses, and graph projection. Do not introduce live network scanners, web APIs, or databases in M8.
2. **Preserve M1–M7 Baseline Integrity:**  
   Maintain all existing modules (`models.py`, `graph.py`, `traversal.py`, `analysis.py`, `mitigation.py`, `reporting.py`, `loader.py`, `conditions.py`, `pipeline.py`) without breaking public APIs or existing tests.
3. **Implement Graph Projection Layer:**  
   Mediate all interactions between M8 security models and the M1–M4 graph engine through `GraphProjection`.
4. **Resolve Previous Audit Findings in Tracked Sequence:**  
   - Fix M7 metadata preservation and schema versioning via the M8 report adapter.
   - Refactor graph copying in criticality analysis and recursive traversals in M8.5.
   - Introduce transition IDs to prepare for multigraph support.
5. **Enforce Ethical Safety Guardrails:**  
   Require all future active collection modules (M9, M10) to validate targets against an immutable `CollectionScope` and prohibit raw credential storage.
6. **Execute Milestone 8 in Phased Slices:**  
   Implement M8.1 through M8.6B sequentially, requiring 100% test passing before advancing.

---
*End of Architecture Review and M8 Specification.*
