# Project Proposal

## Project title

Cybersecurity Attack-Path and Network Weakness Analyzer

## Background

Network security can be studied as a graph problem. Systems and services can
be modeled as vertices, while directional trust or communication transitions
can be modeled as directed edges. This representation allows reachability and
path analysis to be discussed using precise mathematical definitions.

## Proposed objectives

The project proposes a modular Python application that will:

1. Represent a computer network as a directed graph.
2. Identify modeled paths from exposed nodes to sensitive targets.
3. Determine which targets are reachable under the supplied graph assumptions.
4. Evaluate the effect of removing or disabling vertices and edges.
5. Compare baseline reachability with reachability after simulated defensive
   mitigations.
6. Explain the results using Discrete Mathematics terminology.

## Scope and limitations

The first version will use simulated, offline data only. It will not connect to
or inspect real systems and will not perform scanning, exploitation, credential
collection, or vulnerability verification.

The application will report modeled weaknesses in the graph, such as an
exposed source having a path to a sensitive target. Such a result is dependent
on the graph data and logical conditions supplied by the user. It is not a
verified real-world vulnerability and does not prove that a real network is
secure.

The first version will focus on graph analysis and deterministic reporting.
Live integrations, automated remediation, authenticated assessment, and
production deployment are outside the project scope.

## Planned outcome

The completed project will provide a testable prototype that reports modeled
attack paths, reachability, critical graph components, and the effect of
simulated mitigations. The graph foundation, directed reachability, bounded
attack-path enumeration, critical-component analysis, defensive mitigation
comparisons, structured text and JSON reporting, offline network ingestion,
reusable pipeline orchestration, a scriptable CLI, modeled weaknesses,
safe AST-based Boolean transition conditions, and scenario metadata preservation
are implemented across Milestones 1 through 7.


## Discrete Mathematics relevance

The project will demonstrate:

- Directed graph construction and adjacency-list representation.
- Breadth-first or depth-first traversal.
- Reachability and path enumeration.
- Limits of counting or listing all simple paths.
- Critical-vertex and critical-edge reasoning.
- Boolean transition constraints.
- Comparison of graph properties under controlled modifications.

The detailed contracts, complexity considerations, testing strategy, and
acceptance criteria are defined in [PROJECT_SPEC.md](PROJECT_SPEC.md).

## Technology and development approach

- Python is the primary programming language.
- The standard library is preferred for the initial implementation.
- Modules will separate graph representation, traversal, analysis, mitigation,
  reporting, and sample data.
- Unit tests will cover normal cases, invalid inputs, cycles, disconnected
  graphs, path limits, and mitigation comparisons.

## Current status

**Original proposal baseline (M0–M7):** Milestones 1 through 7 established the typed node model, directed adjacency-list graph, BFS/DFS traversal and bounded simple attack-path enumeration, critical-node and critical-edge analysis, defensive mitigation scenarios, structured plain-text and JSON reporting, offline JSON network ingestion, pipeline orchestration, CLI execution, modeled weaknesses, safe AST propositional condition evaluation, and Schema 1.1 conditional support.

**Current repository status (M1–M15 completed):** Subsequent milestones (M8–M15) extended this original proposal with unified security models and multigraph projections (M8), scope-enforced discovery (M9), read-only host assessment (M10), offline-first vulnerability correlation (M11), evidence-backed transition synthesis and 3-valued Kleene path tracing (M12), multi-view risk scoring (M13), hypothetical domain mitigation simulation and remediation ranking (M14), and a FastAPI + React web application with final stabilization (M15 / M15.5). See [README.md](README.md) and [docs/M15_5_FINAL_STABILIZATION_REPORT.md](docs/M15_5_FINAL_STABILIZATION_REPORT.md) for the implemented M1–M15 system.



## Contributors

Add the names of all four team members here.