# Cybersecurity Attack-Path and Network Weakness Analyzer

## Overview

The Cybersecurity Attack-Path and Network Weakness Analyzer is a Python-based
academic project applying Discrete Mathematics to the analysis of a simulated
computer network.

The planned application will represent a network as a directed graph. Vertices
will represent devices or systems, and directed edges will represent modeled
connections or transitions. It analyzes reachability from exposed nodes to
sensitive targets, identifies critical graph components, and compares the modeled
network before and after simulated mitigations.

The graph foundation was implemented in Milestone 1. Directed graph traversal
(BFS, DFS, shortest path) and bounded simple attack-path enumeration were
implemented in Milestone 2. Critical-node and critical-edge analysis were
implemented in Milestone 3. Defensive mitigation analysis and baseline-versus-mitigated
comparison are implemented in Milestone 4. Structured text and JSON reporting
are implemented in Milestone 5. Offline JSON network ingestion, reusable pipeline
orchestration, and a scriptable CLI are implemented in Milestone 6. Modeled weaknesses,
Boolean transition conditions, and scenario metadata preservation are implemented
in Milestone 7.


## Objectives

- Define a clear directed-graph model for a simulated computer network.
- Find modeled paths from exposed nodes to sensitive targets.
- Analyze reachability and identify critical vertices and edges.
- Simulate defensive changes and compare attack-path reachability before and
  after mitigation.
- Demonstrate practical applications of Discrete Mathematics concepts.
- Produce deterministic, testable, and explainable analysis results.

## Planned Discrete Mathematics Concepts

- Directed graphs, vertices, edges, adjacency-list representation, and paths.
- Graph traversal and reachability (BFS and DFS).
- Simple-path enumeration and path-counting limitations (#P-completeness).
- Critical vertices and edges based on changes in reachability.
- Boolean conditions and constraints on modeled transitions.
- Comparison of graph properties before and after graph modifications.

## Planned Technology

- **Primary language:** Python
- **Implementation approach:** Python standard library unless a dependency is
  justified later
- **Testing:** Python `unittest` or an equivalent documented test runner
- **Version control:** Git and GitHub

## Scope

The planned initial implementation will use offline, simulated network data.
It will not scan, probe, attack, exploit, or modify real computer systems.
Analysis results will describe the supplied model and its assumptions; they
will not constitute proof of a real-world vulnerability or proof that a
network is secure.

Live network discovery, vulnerability verification, credential handling,
exploit execution, and production security decisions are out of scope.

## Project Status

**Status:** Milestone 7 - modeled weaknesses, Boolean transition conditions, and scenario metadata preservation implemented

Milestone 1 implemented the directed graph and immutable node/edge data models.
Milestone 2 implemented deterministic BFS reachability, shortest-path calculation,
DFS traversal, and resource-bounded simple attack-path enumeration.
Milestone 3 implemented critical-node and critical-edge analysis measuring
reachability reduction to protected targets under component removal.
Milestone 4 implements defensive mitigation scenarios and baseline-versus-mitigated
reachability and bounded path comparisons.
Milestone 5 implements the reporting layer: human-readable plain-text reports and
deterministic JSON reports covering all M1–M4 analysis results.
Milestone 6 implements offline JSON network ingestion, end-to-end analysis
orchestration, and a scriptable CLI.
Milestone 7 implements modeled weaknesses, safe AST-based Boolean transition
conditions, closed-world evaluation, Schema 1.1 conditional networks, and
metadata preservation.
Milestone 8 adds immutable security domain records, deterministic graph
projection, a transition-preserving keyed multigraph, iterative DFS and
simple-path enumeration, canonical security JSON serialization, and an
offline domain pipeline. The simple DirectedGraph remains the compatibility
surface for M1-M7 analysis; MultiDirectedGraph preserves parallel transition
IDs without adding multigraph traversal.

## Command-Line Interface (CLI)

The application provides a command-line interface for running demonstrations and analyzing custom network models:

```bash
# Run the built-in 6-node demonstration network
python main.py

# Analyze an offline JSON network and emit a plain-text report
python main.py -i examples/enterprise_network.json -f text

# Analyze a conditional network using document-level context
python main.py -i examples/conditional_network.json -f text

# Override context on the CLI with specific active conditions
python main.py -i examples/conditional_network.json -f text -c vpn_access db_credentials

# Explicitly clear all context (only unconditional transitions passable)
python main.py -i examples/conditional_network.json -f json -c

# Analyze a network and emit strictly pure JSON directly to stdout
python main.py -i examples/enterprise_network.json -f json

# Redirect pure JSON report to a file
python main.py -i examples/enterprise_network.json -f json -o report.json

# Constrain path enumeration with global limits
python main.py -i examples/enterprise_network.json --max-paths 50 --max-depth 4
```

## Programmatic API Usage

Analyze an offline network document programmatically in a single call:

```python
from src.attack_path_analyzer import (
    AnalysisConfiguration,
    load_network_from_json,
    render_json_report,
    render_text_report,
    run_analysis_pipeline,
)

# Load network topology, scenario, and metadata
graph, scenario, metadata = load_network_from_json("examples/enterprise_network.json")

# Configure analysis limits
config = AnalysisConfiguration(max_paths=100, max_depth=5)

# Execute the complete analysis pipeline
report = run_analysis_pipeline(
    graph=graph,
    scenario=scenario,
    config=config,
    metadata=metadata,
)

# Render results
print(render_text_report(report))
json_output = render_json_report(report)
```

## Reporting API (Low-Level)

Generate and render a complete analysis report using the reporting API:

```python
from src.attack_path_analyzer import (
    build_analysis_report,
    render_text_report,
    render_json_report,
)

# graph, enumeration, critical_nodes, critical_edges, comparison
# are pre-computed from M1–M4 APIs (see main.py for a complete example).

report = build_analysis_report(
    graph,
    baseline_reachable_targets=reachable_targets,
    path_enumeration=enumeration,
    critical_node_analysis=critical_nodes,
    critical_edge_analysis=critical_edges,
    mitigation_comparison=comparison,
)

print(render_text_report(report))   # human-readable plain text

import json
json_str = render_json_report(report)
json.loads(json_str)               # verify: parses successfully
```

Canonical M8 records can be serialized independently:

```python
from src.attack_path_analyzer import (
    canonical_json,
    serialize_assessment_bundle,
    run_security_assessment_pipeline,
)

bundle = serialize_assessment_bundle(assessment, assets=assets, hosts=hosts)
json_text = canonical_json(bundle)  # deterministic, sorted-key JSON
result = run_security_assessment_pipeline(
    assessment, assets=assets, hosts=hosts, services=services,
)
simple_graph = result.projection.graph
lossless_graph = result.multigraph
```

Serialization rejects naive timestamps and prohibited secret fields. Input,
domain, and report schema versions are retained independently. Legacy offline
network documents with schema versions 1.0 and 1.1 remain supported by the
existing loader. The application performs no network access or live scanning.


See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the detailed design and
[PROJECT_PROPOSAL.md](PROJECT_PROPOSAL.md) for the project proposal summary.

## Contributors

Add the names of all four team members here.
