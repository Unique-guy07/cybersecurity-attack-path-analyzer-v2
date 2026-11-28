# Graph Representation, Operations, and Traversal Algorithms

## Directed graph definition

The application models a directed graph as \(G = (V, E)\), where \(V\) is a
set of unique node identifiers and \(E\) is a set of ordered pairs
\((u, v)\). An edge \(u \rightarrow v\) represents a modeled directional
transition. It is not evidence that a corresponding real-world connection or
vulnerability has been verified.

## Representation

`DirectedGraph` stores:

- Nodes in a dictionary keyed by their stable string identifiers.
- Outgoing neighbors in an adjacency-list dictionary:
  `source_id -> set[target_id]`.

The adjacency list preserves direction. Therefore, `A -> B` and `B -> A` are
separate edges. Neighbor and edge output is sorted dynamically before it is returned so
that demonstrations, traversals, and tests are strictly deterministic.

## Invariants and policies

- Every node identifier is a non-empty string and is unique in the graph.
- Every adjacency-list key has a corresponding node.
- Every target in an adjacency set has a corresponding node.
- Parallel edges are not allowed for one ordered pair and are rejected.
- Self-loops are allowed, so `A -> A` is a valid edge.
- Nodes and edges are immutable value objects after construction.
- Graph queries return tuples or immutable records rather than internal
  mutable collections.
- A graph stores modeled relationships only; it does not inspect a live
  network.

## Core Operations

Adding a node creates an empty outgoing-neighbor set. Adding an edge validates
both endpoints and then inserts the target into the source's adjacency set.
Removing a node deletes its outgoing list and removes the node from every
remaining outgoing list, which removes both incoming and outgoing incident
edges. Removing an edge deletes only the specified ordered pair.

Outgoing neighbors are read directly from the source adjacency list. Incoming
neighbors are computed by scanning all stored source vertices because this
implementation stores only outgoing lists. The `copy` operation copies the
node dictionary and every adjacency set directly, producing independent
dictionaries and sets; immutable node records can be shared safely.

## Traversal and Path Algorithms (Milestone 2)

### Breadth-First Search (BFS) Reachability

`bfs_reachable(graph, source)` finds all nodes reachable from `source` via
directed transitions. It expands level-synchronously using a FIFO queue of
node identifiers and a global `visited` set.

- **Determinism and Neighbor Sorting:** Outgoing neighbors are examined via
  `graph.outgoing_neighbors()`, which sorts targets lexicographically on each
  expansion.
- **Cycles and Self-loops:** The global `visited` set prevents revisiting nodes,
  guaranteeing termination in cyclic graphs.
- **Self-reachability:** A vertex is trivially reachable from itself via a
  0-edge path; `source` is the first element of the returned tuple.

### BFS Shortest Path

`bfs_shortest_path(graph, source, target)` returns the shortest directed simple
path from `source` to `target`, measured strictly by the number of edges.

- **Predecessor Map:** To optimize memory, the algorithm maintains a FIFO queue
  containing only node identifiers and a `predecessors: dict[str, str | None]`
  mapping, rather than storing full path tuples in the queue.
- **Path Reconstruction:** Once `target` is discovered, the shortest path is
  reconstructed by backtracking through `predecessors` in \(O(L)\) time, where
  \(L\) is the path edge count.
- **Tie-Breaking:** If multiple shortest paths have identical edge length, ties
  are broken deterministically by the lexicographical order in which outgoing
  neighbors are visited.
- **Identity:** If `source == target`, the path `(source,)` (0 edges) is returned.
- **Unreachable:** If `target` cannot be reached, `None` is returned.

### Depth-First Search (DFS) Traversal

`dfs_traversal(graph, source)` traverses the graph in depth-first preorder.
It uses a global `visited` set to avoid infinite loops across directed cycles.
Neighbors are visited in deterministic lexicographical order.

### Simple Attack-Path Enumeration

`find_simple_paths(graph, source, target, *, max_paths=100, max_depth=None)`
enumerates simple directed paths from `source` to `target`.

- **Simple Path Definition:** A path is simple if no vertex occurs more than once.
- **Path-Local Visited Set:** Unlike BFS/DFS reachability which uses a global
  visited set, simple path enumeration uses a *path-local visited set* during
  backtracking. When the search backtracks from a node, the node is removed from
  the path-local set so it may be reused in other distinct paths.
- **Cycle and Self-Loop Handling:** If an edge leads to a vertex already present
  in the current path, it is discarded immediately, ensuring simple paths never
  contain cycles or self-loops.
- **Path Depth Definition:** Path depth is defined strictly as the **number of
  directed edges** in the path. A path with \(k\) vertices has depth \(k - 1\) edges.
  For `source == target`, the trivial simple path is `(source,)` with 0 edges.
- **Resource Limits and Accurate Truncation Detection:**
  - `max_paths`: Maximum number of paths returned. To definitively distinguish
    between "all existing paths were enumerated" and "more paths exist than the
    limit", the search collects up to `max_paths + 1` paths. If `max_paths + 1`
    paths are found, the search terminates immediately, discards the extra path,
    sets `truncated = True`, and provides an explanatory warning.
  - `max_depth`: Maximum number of edges permitted. When a candidate branch
    reaches `max_depth`, further exploration along that edge is pruned.
  - **Dynamic Reachability Probes:** When an edge is pruned by `max_depth`,
    `_can_reach_target(neighbor)` performs a reachability check from that neighbor
    to determine if `target` could genuinely be reached without reusing any vertex
    currently in `path_visited`. Once depth truncation is confirmed, subsequent
    probes are bypassed. If dead ends at `max_depth` cannot reach `target`,
    `truncated` is not falsely marked `True`.
  - If search completes without encountering limit boundaries, `truncated` is
    `False` and `warning` is `None`.

## Critical-Node and Critical-Edge Analysis (Milestone 3)

Milestone 3 evaluates the resilience of protected targets against structural
modifications to the network graph. It answers the fundamental security question:
*Which individual components (intermediate nodes or directed transitions) are
single points of failure whose removal prevents modeled entry points from reaching
protected assets?*

### Criticality Metric and Formal Definition

The analysis measures criticality strictly as the **reduction in reachability to
protected targets**, rather than the number of lost simple paths.

Let \(G = (V, E)\) be the directed graph model.
- Let \(S \subseteq V\) be the set of entry points (\(v.\text{is\_entry\_point} = \text{True}\)).
- Let \(T \subseteq V\) be the set of protected targets (\(v.\text{is\_protected\_target} = \text{True}\)).
- For any node \(u \in V\), let \(R(G, u) \subseteq V\) denote the set of nodes reachable
  from \(u\) via directed edges in \(G\), as computed by BFS:
  \[
  R(G, u) = \{v \in V \mid u \rightsquigarrow_G v\}
  \]
- The baseline set of reachable protected targets \(B(G)\) is the intersection of
  protected targets with the union of nodes reachable from all entry points:
  \[
  B(G) = T \cap \bigcup_{s \in S} R(G, s)
  \]

### Candidate Component Eligibility

1. **Candidate Intermediate Nodes:**
   To focus specifically on defensive architecture and intermediate choke points,
   candidate nodes are strictly filtered to vertices that are neither entry points
   nor protected targets:
   \[
   V_{\text{cand}} = \{v \in V \mid \neg v.\text{is\_entry\_point} \land \neg v.\text{is\_protected\_target}\}
   \]
   Entry points and protected targets are excluded from vertex removal analysis.
   Candidates are evaluated in deterministic lexicographical order of their identifiers.

2. **Candidate Directed Edges:**
   Every directed edge in the graph \(e = (u, v) \in E\) is an eligible candidate,
   including edges incident to entry points or protected targets, and self-loops.
   Candidates are evaluated in deterministic lexicographical order of \((u, v)\).

### One-at-a-Time Removal and Impact Formulation

For each candidate component \(c\) (either a node \(v \in V_{\text{cand}}\) or an
edge \(e \in E\)):
1. A fresh scenario graph is instantiated: \(G' = G - c\).
   - If \(c = v\), \(G' = (V \setminus \{v\}, E \setminus \{(x, y) \in E \mid x = v \lor y = v\})\).
   - If \(c = e = (u, v)\), \(G' = (V, E \setminus \{(u, v)\})\).
2. The retained reachable protected targets \(B(G')\) are recomputed from the entry
   points:
   \[
   B(G') = T \cap \bigcup_{s \in S} R(G', s)
   \]
3. The set of lost protected targets \(A(c)\) is computed via set difference:
   \[
   A(c) = B(G) \setminus B(G')
   \]
4. The numerical impact score \(I(c)\) is the cardinality of lost targets:
   \[
   I(c) = |A(c)|
   \]
5. A component is classified as **critical** if and only if its removal disconnects
   at least one previously reachable protected target:
   \[
   \text{is\_critical}(c) \iff I(c) > 0
   \]
Zero-impact candidates (\(I(c) = 0\)) are included in the results to provide
complete visibility into non-critical components and architectural redundancies.

## Defensive Mitigation Analysis (Milestone 4)

Milestone 4 introduces defensive mitigation scenarios and baseline-versus-mitigated
comparative analysis. A security defender specifies a hypothetical mitigation
disabling one or more intermediate nodes and/or directed transitions simultaneously.
The analyzer applies these modifications to an independent copy of the graph,
computes the resulting reachability and bounded simple attack paths, and compares
them against the baseline graph.

### Mitigation Scenario Model

A `MitigationScenario` specifies:
- `disabled_nodes`: A collection of intermediate node identifiers to remove.
- `disabled_edges`: A collection of directed edges (`Edge` objects or `(source, target)` pairs) to remove.

**Normalization and Determinism:**
- Node identifiers and edges are automatically deduplicated.
- `disabled_nodes` is sorted lexicographically.
- `disabled_edges` is sorted by `(edge.source, edge.target)`.

### Eligibility Rules and Validation

1. **Intermediate Nodes Only:**
   A node may be disabled if and only if:
   - It exists in the baseline graph.
   - It is neither an entry point (`is_entry_point == False`) nor a protected target (`is_protected_target == False`).
   Attempts to disable an entry point, a protected target, or an unknown node are rejected with explicit exceptions (`ValueError` or `KeyError`).

2. **Directed Edges:**
   Any directed edge existing in the baseline graph may be disabled, including edges incident to entry points or protected targets. Direction is preserved: disabling `A -> B` does not disable `B -> A`. Attempts to disable nonexistent edges raise `KeyError`.

3. **Redundant Incident Instructions:**
   If a scenario specifies disabling both a node and an edge incident to that node, the instruction is treated as a valid redundant instruction. Edges are removed prior to node removal in the scenario copy, ensuring all requested removals succeed without conflict.

### Graph-Copy Isolation

All scenario changes are applied strictly to an independent copy of the baseline
graph produced via `graph.copy()`. The baseline graph is never mutated, guaranteeing
repeatable, side-effect-free evaluations across sequential scenarios.

### Reachability Comparison Equations

Let \(G = (V, E)\) be the baseline graph, \(S \subseteq V\) the set of entry points,
and \(T \subseteq V\) the set of protected targets.

1. **Baseline Reachable Targets (\(B\)):**
   \[
   B = T \cap \bigcup_{s \in S} R(G, s)
   \]
   where \(R(G, s)\) is the set of vertices reachable from \(s\) via BFS.

2. **Mitigated Scenario Graph (\(G_M\)):**
   Scenario \(M = (M_V, M_E)\) is applied to an isolated copy:
   \[
   G_M = G - M_E - M_V
   \]

3. **Mitigated Reachable Targets (\(M_T\)):**
   \[
   M_T = T \cap \bigcup_{s \in S} R(G_M, s)
   \]

4. **Newly Unreachable (Lost) Targets (\(L\)):**
   \[
   L = B \setminus M_T
   \]

5. **Residual (Retained) Targets (\(Q\)):**
   \[
   Q = B \cap M_T = M_T
   \]
   Under removal-only scenarios, reachability is strictly monotonic: disabling
   components cannot create new paths, so \(M_T \subseteq B\) and \(Q = M_T\).
   The target set is partitioned into \(B = Q \cup L\) where \(Q \cap L = \emptyset\).

6. **Impact Metric (\(I\)):**
   The impact count is \(I = |L|\). The mitigation reduces modeled target reachability
   if and only if \(I > 0\).

### Bounded Simple-Path Comparison and Truncation Semantics

Simple attack paths from all entry points to all protected targets are enumerated
in both the baseline and mitigated graphs under identical resource bounds:
`max_paths` (\(K\)) and `max_depth` (\(L\) edges).

- **Baseline Paths (\(P_B\)):** Bounded simple paths in \(G\).
- **Mitigated Paths (\(P_M\)):** Bounded simple paths in \(G_M\).
- **Removed Paths (\(P_{\text{rem}}\)):** Paths present in \(P_B\) but absent from \(P_M\):
  \[
  P_{\text{rem}} = \{p \in P_B \mid p \notin P_M\}
  \]
- **New Paths (\(P_{\text{new}}\)):** Paths present in \(P_M\) but absent from \(P_B\):
  \[
  P_{\text{new}} = \{p \in P_M \mid p \notin P_B\}
  \]

**Truncation and Completeness Guarantees:**
1. When path enumeration is complete on both sides (`baseline_truncated == False` and `mitigated_truncated == False`):
   - Path comparison is marked complete (`path_comparison_complete = True`).
   - In any removal-only mitigation, \(P_{\text{new}} = \emptyset\) strictly holds because every simple path in \(G_M\) is a subgraph of \(G\).
   - \(P_{\text{rem}}\) represents the exact set of simple paths eliminated by the mitigation.
2. When either baseline or mitigated enumeration is truncated (`path_comparison_complete = False`):
   - The comparison result explicitly records truncation flags and attaches explanatory warnings.
   - The analyzer explicitly documents that \(P_{\text{rem}}\) and \(P_{\text{new}}\) represent differences between *bounded returned collections* rather than the exhaustive set of all theoretical simple paths.
   - For example, if baseline enumeration was capped at \(K\) paths, an unreturned baseline path may appear in \(P_M\) after other paths were eliminated, creating an apparent "new path" in bounded collections.
   - Target reachability (\(B, M_T, L, Q\)) remains exact regardless of path truncation because it is computed independently via BFS.

## Complexity


Let \(V\) be the number of vertices, \(E\) the number of directed edges,
\(V_R \le V\) the number of vertices reached/visited by a traversal,
\(d_{in}(v)\) the in-degree of vertex \(v\), \(d_{out}(v)\) its out-degree, and
\(d_{\max} = \max_{v} d_{out}(v)\) the maximum out-degree in the graph.
Let \(S\) be the set of entry points, \(T\) the set of protected targets,
\(K_V = |V_{\text{cand}}| \le V\) the number of intermediate candidate nodes, and
\(K_E = |E| = E\) the number of candidate edges.

By convention, \(d \log d = 0\) when \(d \le 1\). The average-case hash-table
bounds assume ordinary key distribution and no adversarial hash collisions.

| Operation | Time Complexity | Auxiliary Space | Notes |
|---|---:|---:|---|
| Add node | \(O(1)\) avg expected | \(O(1)\) | Dictionary insertion |
| Add edge | \(O(1)\) avg expected | \(O(1)\) | Set insertion after endpoint checks |
| Remove edge | \(O(1)\) avg expected | \(O(1)\) | Set removal after endpoint checks |
| Has node/edge | \(O(1)\) avg expected | \(O(1)\) | Dictionary/set lookup |
| Outgoing neighbors | \(O(d_{out} \log d_{out})\) | \(O(d_{out})\) | Sorts outgoing neighbors |
| Incoming neighbors | \(O(V + d_{in} \log d_{in})\) avg expected | \(O(d_{in})\) | Checks each source set, then sorts matches |
| Remove node | \(O(V)\) avg expected | \(O(1)\) | Deletes one list, then discards from each remaining set |
| List all edges | \(O(V \log V + E + \sum_v d_{out}(v) \log d_{out}(v))\) | \(O(V + E)\) | Sorts vertex IDs and each outgoing-neighbor set |
| Copy graph | \(O(V + E)\) avg expected | \(O(V + E)\) | Copies dictionaries and adjacency sets directly |
| BFS Reachability | \(O\left(V_R + \sum_{v \in V_R} d_{out}(v) \log d_{out}(v)\right)\) | \(O(V_R)\) | Frontier queue and visited set; bounded by \(O(V + E \log d_{\max})\) |
| BFS Shortest Path | \(O\left(V_R + \sum_{v \in V_R} d_{out}(v) \log d_{out}(v)\right)\) | \(O(V_R)\) | Node-ID queue and predecessor map; bounded by \(O(V + E \log d_{\max})\) |
| DFS Traversal | \(O\left(V_R + \sum_{v \in V_R} d_{out}(v) \log d_{out}(v)\right)\) | \(O(V_R)\) | Preorder recursion stack and global visited set; bounded by \(O(V + E \log d_{\max})\) |
| Simple Path Enumeration | \(O(S_{\text{search}} + K \cdot L)\) | \(O(V + K \cdot L)\) | \(S_{\text{search}}\) search tree explorations, \(K\) returned paths of length \(\le L\) edges |
| Critical-Node Analysis | \(O(|S|(V + E \log d_{\max}) + K_V(V + E + |S|(V + E \log d_{\max})))\) | \(O(V + E + K_V \cdot |T|)\) | Baseline BFS + \(K_V\) copies, node deletions, BFS recomputations |
| Critical-Edge Analysis | \(O(|S|(V + E \log d_{\max}) + E(V + E + |S|(V + E \log d_{\max})))\) | \(O(V + E + E \cdot |T|)\) | Baseline BFS + \(E\) copies, edge deletions, BFS recomputations |
| Mitigation Comparison | \(O(|S|(V + E \log d_{\max}) + S_{\text{search}} + S_{\text{search}}' + (P_B + P_M)L)\) | \(O(V + E + (P_B + P_M)L)\) | 1 copy + removals + dual reachability & path enumeration + set diff |


### Detailed Traversal and Sorting Complexity Analysis

Standard textbook BFS/DFS algorithms assume static adjacency lists and run in
\(O(V + E)\) time. In this implementation, `outgoing_neighbors()` dynamically sorts
neighbor identifiers lexicographically to guarantee strict determinism across
different Python runtime environments.

Consequently:
- For each expanded vertex \(v \in V_R\), sorting its outgoing neighbors takes
  \(O(d_{out}(v) \log d_{out}(v))\) time.
- Summing over all visited vertices, the total traversal time is:
  \[
  O\left(V_R + \sum_{v \in V_R} d_{out}(v) \log d_{out}(v)\right) \subseteq O(V + E \log d_{\max})
  \]
- Auxiliary space is \(O(V_R)\) for the queue/stack and visited tracking,
  distinguished from the \(O(V_R)\) memory required to store the returned tuple.

### Detailed Simple Path Enumeration Complexity Analysis

Simple path counting in general directed graphs is a known **#P-complete**
problem, and enumerating all simple paths is **NP-hard** because a graph may
contain up to \(O(V!)\) simple paths in the worst case (e.g. dense complete graphs).

When bounded by `max_paths` (\(K\)) and `max_depth` (\(L\) edges):
- **Search Effort (\(S\)):** Backtracking traverses branches of the search tree
  until either \(K + 1\) valid paths to `target` are found or all candidate paths
  of edge length \(\le L\) are exhausted. The search work \(S\) accounts for:
  1. Traversal of candidate paths and dead-end branches that fail to reach `target`.
  2. Dynamic neighbor sorting at each visited step in the backtracking tree.
  3. Depth-truncation reachability probes: When an edge is pruned because
     `current_depth + 1 > max_depth`, `_can_reach_target` runs a BFS restricted to
     unvisited nodes. Once depth truncation is confirmed, subsequent probes are
     bypassed. However, prior to confirmation, multiple failed probes may be
     executed on dead ends.
  In the worst case (e.g. dense graphs with many dead ends), \(S\) is bounded by
  \(O(d_{\max}^L)\) when bounded by depth \(L\), or \(O(V!)\) if depth is unbounded.
- **Output Construction (\(K \cdot L\)):** Storing and returning \(K\) paths, each
  with at most \(L + 1\) vertices (\(L\) edges), requires \(O(K \cdot L)\) time and
  memory.
- **Auxiliary Space:** Working memory is strictly \(O(V)\) for the recursion call
  stack, `path_visited` set, and reachability probe structures. Returned-result
  storage is \(O(K \cdot L)\). Total space is \(O(V + K \cdot L)\).

This demonstrates why resource limits (`max_paths`, `max_depth`) are mathematically
essential to prevent combinatorial explosion in security attack-path analysis.

### Detailed Critical-Component Analysis Complexity

The critical-component evaluation employs a baseline reachability computation followed
by one-at-a-time component isolation:

1. **Baseline Reachability Computation:**
   For all \(|S|\) entry points, computing target reachability takes
   \(O\left(\sum_{s \in S} (V_R(s) + \sum_{v \in V_R(s)} d_{out}(v) \log d_{out}(v))\right) \subseteq O(|S| \cdot (V + E \log d_{\max}))\) time.
2. **Critical Node Evaluation:**
   For each of the \(K_V\) intermediate candidate nodes:
   - Graph copy: \(O(V + E)\).
   - Node removal: \(O(V)\) to delete the node and remove incident edges from adjacency sets.
   - Reachability recomputation across \(|S|\) entry points: \(O(|S| \cdot (V + E \log d_{\max}))\).
   - Set difference: \(O(|T|)\) to determine lost targets \(B(G) \setminus B(G - v)\).
   Total time: \(O(|S|(V + E \log d_{\max}) + K_V(V + E + |S|(V + E \log d_{\max})))\).
   When \(|S| = O(1)\), this simplifies to \(O(K_V(V + E \log d_{\max}))\).
3. **Critical Edge Evaluation:**
   For each of the \(E\) candidate edges:
   - Graph copy: \(O(V + E)\).
   - Edge removal: \(O(1)\) to delete the directed edge from the source's adjacency set.
   - Reachability recomputation across \(|S|\) entry points: \(O(|S| \cdot (V + E \log d_{\max}))\).
   - Set difference: \(O(|T|)\) to determine lost targets \(B(G) \setminus B(G - e)\).
   Total time: \(O(|S|(V + E \log d_{\max}) + E(V + E + |S|(V + E \log d_{\max})))\).
   When \(|S| = O(1)\), this simplifies to \(O(E(V + E \log d_{\max}))\).
4. **Space Complexity:**
   - Auxiliary space during analysis: \(O(V + E)\) working memory to maintain the copied
     scenario graph and BFS traversal queues/visited sets.
   - Result storage: \(O(K_V \cdot |T|)\) for node impact records and \(O(E \cdot |T|)\) for
     edge impact records.

### Detailed Mitigation Comparison Complexity

Evaluating a defensive mitigation scenario \(M = (M_V, M_E)\) involves:

1. **Baseline Reachability and Path Enumeration:**
   - Baseline reachability takes \(O(|S| \cdot (V + E \log d_{\max}))\) time.
   - Baseline bounded simple-path enumeration takes \(O(S_{\text{search}} + P_B \cdot L)\) time,
     where \(P_B \le K\) paths of edge length \(\le L\) are returned.
2. **Graph Isolation and Modification:**
   - One graph copy takes \(O(V + E)\) time.
   - Removing \(|M_E|\) edges takes \(O(|M_E|)\) time.
   - Removing \(|M_V|\) intermediate nodes takes \(O(|M_V| \cdot V)\) time.
3. **Mitigated Reachability and Path Enumeration:**
   - Mitigated reachability on \(G_M\) takes \(O(|S| \cdot (V + E \log d_{\max}))\) time.
   - Mitigated path enumeration on \(G_M\) takes \(O(S_{\text{search}}' + P_M \cdot L)\) time,
     where \(P_M \le K\) paths of edge length \(\le L\) are returned.
4. **Target and Path Comparison:**
   - Target set differences (\(B \setminus M_T\)) take \(O(|T|)\) time.
   - Path comparisons (hashing and filtering tuples of length \(\le L\)) take
     \(O((P_B + P_M) \cdot L)\) time.
5. **Total Bounds:**
   - Total time is \(O(|S|(V + E \log d_{\max}) + S_{\text{search}} + S_{\text{search}}' + (P_B + P_M) \cdot L)\).
   - Auxiliary space is strictly \(O(V + E + (P_B + P_M) \cdot L)\) for the copied graph,
     traversal state, and returned immutable collections.

## Discrete Mathematics Mapping

| Project Concept | Mathematical Concept | Formal Definition |
|---|---|---|
| Network Model | Directed Graph | \(G = (V, E)\) with vertex set \(V\) and ordered edge set \(E \subseteq V \times V\) |
| Transition | Directed Edge | Ordered pair \((u, v)\) indicating directional communication from \(u\) to \(v\) |
| Reachability | Reflexive-Transitive Closure | \(u \rightsquigarrow v \iff \exists\) directed path from \(u\) to \(v\) |
| Walk vs. Path | Simple Path | A directed sequence of vertices \((v_0, v_1, \dots, v_k)\) where all \(v_i\) are distinct |
| Shortest Path | Unweighted Geodesic Distance | Path minimizing edge count \(\min \{k \mid v_0 \rightarrow \dots \rightarrow v_k\}\) |
| Path Boundedness | Computational Complexity & #P-Completeness | Finite resource constraints on NP-hard enumeration |
| Critical Vertex | Relative Cut-Vertex (Articulation Point) | Vertex \(v\) whose removal reduces reachability: \(|B(G) \setminus B(G - v)| > 0\) |
| Critical Edge | Relative Bridge (Cut-Edge) | Directed edge \(e\) whose removal reduces reachability: \(|B(G) \setminus B(G - e)| > 0\) |
| Subgraph Inducement | Graph Modification | Node deletion \(G - v\) and edge deletion \(G - e\) |
| Lost Target Impact | Set Difference and Cardinality | Relative complement \(A(c) = B(G) \setminus B(G - c)\) and impact \(|A(c)|\) |
| Mitigation Scenario | Simultaneous Subgraph Modification | Graph transformation \(G_M = G - M_E - M_V\) |
| Reachability Monotonicity | Monotonicity of Reachable Sets | Subgraph property: \(G_M \subseteq G \implies R(G_M, s) \subseteq R(G, s)\) |
| Target Partition | Disjoint Union Decomposition | \(B = Q \cup L\) where \(Q = B \cap M_T\) and \(L = B \setminus M_T\), \(Q \cap L = \emptyset\) |
| Bounded Path Difference | Relative Set Complement | Removed paths \(P_B \setminus P_M\) and newly exposed paths \(P_M \setminus P_B\) |

## Reporting Layer (Milestone 5)

The reporting layer converts pre-computed M1–M4 analysis results into
deterministic human-readable text and machine-readable JSON reports.  It
**never reruns graph algorithms**; all analysis sections must be supplied by
the caller as pre-computed values, or left as `None` to indicate the analysis
was not performed.

### Public API

| Symbol | Kind | Description |
|---|---|---|
| `AnalysisReport` | frozen dataclass | Immutable container for all report sections. |
| `build_analysis_report(graph, *, ...)` | function | Construct an `AnalysisReport` from a graph and pre-computed results. |
| `render_text_report(report)` | function | Render an `AnalysisReport` as a plain-text string. |
| `render_json_report(report)` | function | Render an `AnalysisReport` as a deterministic JSON string. |

### AnalysisReport Fields

| Field | Type | Semantics |
|---|---|---|
| `title` | `str` | Human-readable report title (non-empty). |
| `schema_version` | `str` | JSON schema version; currently `"1.0"`. |
| `verification_status` | `str` | Always `"not_verified"` — results are modelled, not confirmed. |
| `simulation_note` | `str` | Mandatory disclaimer. |
| `node_count` | `int` | Vertex count from the graph at build time. |
| `edge_count` | `int` | Directed-edge count from the graph at build time. |
| `entry_point_ids` | `tuple[str, ...]` | Lexicographically sorted entry-point IDs. |
| `protected_target_ids` | `tuple[str, ...]` | Lexicographically sorted protected-target IDs. |
| `baseline_reachable_targets` | `tuple[str, ...] \| None` | Reachable targets, or `None` if reachability was not performed. |
| `baseline_unreachable_targets` | `tuple[str, ...] \| None` | Unreachable targets (complement), or `None`. |
| `shortest_paths` | `tuple[tuple[str, ...], ...] \| None` | Caller-supplied shortest paths, or `None`. |
| `path_enumeration` | `PathEnumerationResult \| None` | Bounded path enumeration result, or `None`. |
| `path_max_paths` | `int \| None` | `max_paths` bound used during enumeration. |
| `path_max_depth` | `int \| None` | `max_depth` bound used during enumeration. |
| `critical_node_analysis` | `tuple[NodeImpact, ...] \| None` | Node-impact records, or `None` if not performed. |
| `critical_edge_analysis` | `tuple[EdgeImpact, ...] \| None` | Edge-impact records, or `None` if not performed. |
| `mitigation_comparison` | `MitigationComparisonResult \| None` | Mitigation result, or `None` if not performed. |
| `report_warnings` | `tuple[str, ...]` | Warnings collected from all sections plus caller-supplied extras. |

### None vs Empty Semantics

The reporting layer carefully distinguishes two states for every optional
section:

- **`None`** — the analysis was **not performed**; the corresponding section
  renders as "Not performed." in text and `null` in JSON.
- **Empty tuple `()`** — the analysis **was performed** but produced no
  results (e.g. no candidate nodes, no simple paths found); the section
  renders a descriptive "none found" message.

This distinction is required by the project specification (Section 3.8) which
states that the implementation must not silently convert an analysis limit
into a claim that no additional results exist.

### Text Report Sections

The text report always emits sections in this fixed order:

1. **Header** — title, verification status, schema version, simulation note.
2. **Graph Summary** — node count, edge count, entry points, protected targets.
3. **Reachability Analysis** — reachable and unreachable protected targets.
4. **Shortest Paths** — caller-supplied shortest path sequences.
5. **Attack Path Enumeration** — path count, truncation flag, per-path listing.
6. **Critical-Node Analysis** — candidate count, critical count, per-node impact.
7. **Critical-Edge Analysis** — candidate count, critical count, per-edge impact.
8. **Mitigation Comparison** — scenario, target sets, path counts, completeness.
9. **Limitations and Warnings** — all accumulated warnings, simulation disclaimer.

### JSON Schema (version 1.0)

```json
{
  "schema_version": "1.0",
  "title": "...",
  "verification_status": "not_verified",
  "simulation_note": "...",
  "graph_summary": {
    "node_count": 6,
    "edge_count": 6,
    "entry_points": ["..."],
    "protected_targets": ["..."]
  },
  "reachability": {
    "baseline_reachable_targets": ["..."] | null,
    "baseline_unreachable_targets": ["..."] | null
  },
  "shortest_paths": [["...", "..."], ...] | null,
  "path_analysis": {
    "paths": [["...", "..."], ...],
    "truncated": false,
    "warning": "..." | null,
    "max_paths": 100 | null,
    "max_depth": 10 | null
  } | null,
  "critical_node_analysis": [
    {
      "node_id": "...",
      "baseline_targets": ["..."],
      "retained_targets": ["..."],
      "lost_targets": ["..."],
      "impact_count": 0,
      "is_critical": false
    }
  ] | null,
  "critical_edge_analysis": [
    {
      "source": "...",
      "target": "...",
      "baseline_targets": ["..."],
      "retained_targets": ["..."],
      "lost_targets": ["..."],
      "impact_count": 0,
      "is_critical": false
    }
  ] | null,
  "mitigation_comparison": {
    "scenario": {
      "disabled_nodes": ["..."],
      "disabled_edges": [{"source": "...", "target": "..."}]
    },
    "baseline_targets": ["..."],
    "mitigated_targets": ["..."],
    "retained_targets": ["..."],
    "lost_targets": ["..."],
    "impact_count": 1,
    "reachability_reduced": true,
    "baseline_paths": [["..."], ...],
    "mitigated_paths": [["..."], ...],
    "removed_paths": [["..."], ...],
    "new_paths": [["..."], ...],
    "baseline_truncated": false,
    "mitigated_truncated": false,
    "path_comparison_complete": true,
    "warnings": ["..."]
  } | null,
  "warnings": ["..."]
}
```

### Determinism

- `render_text_report` and `render_json_report` are both deterministic:
  identical `AnalysisReport` inputs always produce byte-for-byte identical
  output strings.
- `build_analysis_report` derives entry-point IDs and protected-target IDs by
  sorting all node IDs lexicographically before filtering, ensuring stable
  ordering regardless of insertion order.
- JSON serialisation uses `json.dumps(..., sort_keys=False)` with a fixed key
  order defined in the serialisation code, and `ensure_ascii=True` to avoid
  platform-dependent Unicode normalisation differences.

### Warning Accumulation

`build_analysis_report` collects warnings from supplied results in this order:

1. `path_enumeration.warning` (only when `path_enumeration.truncated` is `True`).
2. Each warning in `mitigation_comparison.warnings`.
3. Each string in `extra_warnings`.

Warnings are stored as a `tuple[str, ...]` in `report.report_warnings` and
emitted in the same order in both the text and JSON outputs.

### Complexity

Let \(N\) = node count, \(E\) = edge count, \(P\) = path count,
\(L\) = maximum path length (edges), \(W\) = warning count.

| Operation | Time | Space |
|---|---|---|
| `build_analysis_report` | \(O(N \log N)\) for sorting node IDs | \(O(N)\) |
| `render_text_report` | \(O(N + E + P \cdot L + W)\) for iterating all sections | \(O(N + E + P \cdot L + W)\) output string |
| `render_json_report` | \(O(N + E + P \cdot L + W)\) for building and serialising the document | \(O(N + E + P \cdot L + W)\) output string |

No graph algorithm is run inside the reporting layer; all \(O(P \cdot L)\)
terms come from iterating pre-computed path collections supplied by the
caller.

## Offline Network Ingestion, Pipeline Orchestration, and CLI (Milestone 6)

Milestone 6 establishes offline simulated network ingestion, automated end-to-end
analysis orchestration, and a flexible command-line interface. It separates data
loading, execution pipeline, and user-facing presentation into reusable components.

### Public API

| Symbol | Kind | Description |
|---|---|---|
| `LoadedNetwork` | frozen dataclass | Immutable container for `(graph, scenario, metadata)` supporting tuple unpacking. |
| `load_network_from_dict(data)` | function | Parse and validate a network definition dictionary adhering to Schema 1.0. |
| `load_network_from_json(path_or_str)` | function | Parse and validate a JSON network file path or raw JSON string. |
| `AnalysisConfiguration` | frozen dataclass | Configuration controlling analysis bounds (`max_paths`, `max_depth`), title, and extra warnings. |
| `run_analysis_pipeline(graph, *, ...)` | function | Reusable end-to-end analysis orchestration producing an `AnalysisReport`. |

### JSON Schema Specification (Version 1.0)

Network definitions are specified as offline JSON documents with strict schema validation:

```json
{
  "schema_version": "1.0",
  "metadata": {
    "title": "Corporate Branch Office Network Model",
    "description": "Optional scenario metadata..."
  },
  "nodes": [
    {
      "id": "WAN-Gateway",
      "label": "External Gateway",
      "node_type": "external",
      "is_entry_point": true,
      "is_protected_target": false,
      "sensitivity": "normal"
    }
  ],
  "edges": [
    { "source": "WAN-Gateway", "target": "DMZ-Web" }
  ],
  "mitigation": {
    "disabled_nodes": ["Admin-Jumpbox"],
    "disabled_edges": [
      { "source": "DMZ-Web", "target": "App-Server" }
    ]
  }
}
```

#### Validation Rules

1. **Schema Version:** Must equal string `"1.0"`. Other versions or non-string values raise `ValueError`.
2. **Top-Level Keys:** Required: `"schema_version"`, `"nodes"`, `"edges"`. Optional: `"metadata"`, `"mitigation"`. Any unexpected keys raise `ValueError`.
3. **Nodes:** Must be a list of unique node objects. Each node requires non-empty strings `"id"`, `"label"`, and `"node_type"`. Optional `"is_entry_point"` and `"is_protected_target"` must be strict booleans (`isinstance(v, bool)`). Optional `"sensitivity"` must be a string or `None`. Unknown keys raise `ValueError`. Duplicate node IDs raise `ValueError`.
4. **Edges:** Must be a list of objects with non-empty strings `"source"` and `"target"`. Both endpoints must exist in `"nodes"` (or `KeyError` is raised). Duplicate edges raise `ValueError`. Self-loops are permitted.
5. **Metadata:** Optional dictionary with string keys and JSON-serializable values. A defensive copy is stored.
6. **Mitigation Scenario:** Optional object with `"disabled_nodes"` (list of node IDs) and `"disabled_edges"` (list of source-target dicts). All disabled nodes and edges must exist in the graph (missing entities raise `KeyError`). Disabled nodes cannot include entry points or protected targets (raises `ValueError`).

### Global Path Budget Policy

In multi-entry and multi-target topologies, the number of simple paths grows combinatorially. To prevent denial-of-service or memory exhaustion, `pipeline.py` enforces a **global path budget**:

- `max_paths`: A single global integer budget across all \((s, t)\) pairs where \(s \in S\) and \(t \in T\).
- Entry-target pairs are evaluated in deterministic lexicographical order.
- As paths are discovered, the remaining quota \(\text{remaining} = \text{max\_paths} - \text{len}(\text{collected})\) decreases.
- If any search branch exceeds the remaining budget or depth limit, the search terminates early, `truncated = True` is reported, and a warning is propagated to the analysis report.
- Incomplete path enumeration is never reported as complete.

### Pipeline Orchestration Workflow

`run_analysis_pipeline` coordinates the full analytical lifecycle without side effects:

1. **Title Resolution:** Resolves title according to strict priority: `config.title` (if provided) > `metadata["title"]` (if non-empty) > `"Cybersecurity Attack-Path Analysis Report"`.
2. **Entry & Target Extraction:** Derives and sorts entry points and protected targets lexicographically.
3. **Edge Case Detection:** Detects empty graphs (\(V=0, E=0\)), missing entry points, or missing targets, adding explicit warnings to `report_warnings`.
4. **Reachability Analysis:** Identifies baseline reachable targets from all entry points via BFS.
5. **Shortest Paths:** Computes BFS shortest paths for all reachable \((s, t)\) pairs.
6. **Bounded Path Enumeration:** Runs bounded DFS path enumeration with the global budget using `_collect_bounded_paths`.
7. **Critical Component Analysis:** Evaluates node and edge impact metrics via single-component failure simulations.
8. **Defensive Mitigation:** Evaluates the mitigation scenario (if supplied) and computes retained, lost, and residual attack paths.
9. **Report Construction:** Builds the immutable `AnalysisReport` embedding all findings, disclaimers, and warnings.
10. **Input Preservation:** The input `DirectedGraph` is never mutated.

### Command-Line Interface (`main.py`)

The CLI provides full scriptability for offline analysis:

```text
usage: main.py [-h] [-i INPUT] [--demo] [-f {text,json,both}] [-o OUTPUT]
               [--max-paths MAX_PATHS] [--max-depth MAX_DEPTH]
               [-c [CONTEXT ...]]
```

- **Zero-Argument Mode:** Running `python main.py` runs the complete legacy demonstration walkthrough and outputs text and JSON reports to standard output.
- **`--input / -i`:** Loads and analyzes an offline JSON network file.
- **`--demo`:** Analyzes the built-in 6-node demonstration network. Mutually exclusive with `--input`.
- **`--format / -f`:**
  - `text`: Emits only the plain-text analysis report.
  - `json`: Emits strictly pure JSON directly parseable by downstream pipelines.
  - `both`: Emits the text report followed by labeled JSON (default for `--demo`).
- **`--output / -o`:** Redirects output to a file, creating parent directories if needed.
- **`--max-paths` / `--max-depth`:** Sets traversal bounds.
- **`--context / -c`:** Specifies active condition identifiers. Omitted falls back to document-level context; passing without arguments explicitly clears context (`frozenset()`).

#### Exit Codes

| Code | Category | Meaning |
|---|---|---|
| `0` | Success | Analysis completed successfully; output emitted. |
| `1` | Domain Error | Network validation failed (schema error, broken edge reference, invalid condition syntax, invalid mitigation). |
| `2` | CLI / I/O Error | Invalid command-line arguments, file not found, unparseable JSON syntax, write failure. |

### Complexity Analysis

Let \(V\) = vertex count, \(E\) = edge count, \(S\) = entry points count, \(T\) = protected targets count, \(d_{\max}\) = maximum vertex out-degree, \(K\) = global `max_paths` limit, \(d\) = `max_depth` bound, \(P_B, P_M\) = baseline and mitigated path counts, \(L\) = maximum path length:

| Stage | Time Complexity | Auxiliary Space |
|---|---|---|
| JSON Parsing & Validation | \(O(V + E)\) | \(O(V + E)\) |
| Reachability BFS | \(O(\|S\| \cdot (V + E))\) | \(O(V)\) |
| Shortest Paths BFS | \(O(\|S\| \cdot \|T\| \cdot (V + E \log d_{\max}))\) | \(O(V)\) |
| Bounded Path Enumeration | \(O(\min(K \cdot L, \|S\| \cdot \|T\| \cdot d_{\max}^d))\) | \(O(d + K \cdot L)\) |
| Critical-Node Analysis | \(O(V_{\text{candidates}} \cdot \|S\| \cdot (V + E))\) | \(O(V)\) |
| Critical-Edge Analysis | \(O(E \cdot \|S\| \cdot (V + E))\) | \(O(V)\) |
| Mitigation Comparison | \(O(\|S\| \cdot (V + E) + (P_B + P_M) \cdot L)\) | \(O(V + (P_B + P_M) \cdot L)\) |
| Overall Pipeline Execution | \(O(V \log V + (V + E) \cdot \|S\| \cdot (V + E) + \text{search} + (P_B + P_M) \cdot L)\) | \(O(V + E + (P_B + P_M) \cdot L)\) |

---

## Modeled Weaknesses, Boolean Conditions, and Scenario Metadata (Milestone 7)

### Propositional Logic Transition Conditions

In Milestone 7, edges may declare Boolean transition conditions. A transition \(u \to v\) is traversable under an active context \(\mathcal{C}\) if and only if:

\[
\text{evaluate\_condition}(e.\text{condition}, \mathcal{C}) = \text{True}
\]

If \(e.\text{condition}\) is `None`, the edge is unconditional and always traversable.

#### Propositional Logic Grammar

\[
\text{Expr} \Coloneqq \text{Ident} \mid \text{Expr } \mathbf{and} \text{ Expr} \mid \text{Expr } \mathbf{or} \text{ Expr} \mid \mathbf{not} \text{ Expr} \mid \mathbf{(} \text{Expr} \mathbf{)} \mid \mathbf{True} \mid \mathbf{False}
\]

- **Identifiers:** Validated against `^[A-Za-z_][A-Za-z0-9_]*$`, length \(\le 64\), no Python reserved keywords.
- **Resource Bounds:** Maximum expression length 256 characters. Maximum AST nesting depth 8.
- **Pre-Validation:** Iterative depth checks for parentheses and consecutive unary `not` operators prevent parser stack overflow before invoking `ast.parse`.
- **Closed-World Evaluation:** An identifier evaluates to `True` if present in \(\mathcal{C}\), and `False` otherwise. Short-circuiting is enforced for `and` and `or`. Dynamic code execution (`eval`/`exec`) is forbidden.

### Edge Storage and Identity Semantics

`DirectedGraph` stores full `Edge` records in `self._edges: dict[tuple[str, str], Edge]`:
- **Value Equality:** Two `Edge` instances are equal if and only if all fields (`source`, `target`, `condition`, `weakness`, `label`) match.
- **Topological Identity:** Inside `DirectedGraph`, an edge is uniquely identified by the ordered pair `(source, target)`. Adding a duplicate directed edge raises `ValueError`, regardless of metadata differences. Parallel edges are strictly rejected.
- **Query and Copy:** `get_edge(source, target)` returns the stored `Edge` record. `graph.copy()` deep-copies edge records alongside nodes and adjacency sets.

### Uniform Context Propagation

The resolved context \(\mathcal{C}\) is applied consistently across all analytical operations:
1. **BFS Reachability:** Filters transitions by condition passability under \(\mathcal{C}\).
2. **Shortest Paths:** Discovers shortest paths using only edges passable under \(\mathcal{C}\).
3. **Simple Path Enumeration:** Backtracking DFS prunes branches where edge conditions evaluate to `False` under \(\mathcal{C}\).
4. **Critical Component Analysis:** Critical node and edge impacts are evaluated with reachability computed under \(\mathcal{C}\).
5. **Mitigation Comparison:** The exact same context \(\mathcal{C}\) is applied to both the baseline and mitigated graphs, guaranteeing reachability monotonicity.

### Context Resolution Precedence

The active context \(\mathcal{C}\) is resolved using strict priority:
1. **CLI Explicit Context (`--context` / `-c`):** Explicitly passed identifiers override all document-level context. An explicitly empty `-c` clears all context (`frozenset()`).
2. **Document-Level Context:** The `"context"` array at the root of a Schema 1.1 document.
3. **Default Fallback:** `frozenset()` (only unconditional edges are passable).

### Metadata Preservation and Deterministic Serialization

- **Metadata Validation:** Document metadata is validated recursively at public API boundaries, ensuring all keys are non-empty strings and values belong to JSON-serializable types (`str`, `int`, `float`, `bool`, `None`, and nested lists/dicts).
- **Defensive Deep Copying:** Metadata is deep-copied upon ingestion and report construction to prevent caller mutation from altering stored state.
- **Deterministic Serialization:** Metadata dictionary keys are recursively sorted upon JSON rendering. Target sensitivities are reported in an additive field `"target_sensitivities"` in `"graph_summary"`, preserving report schema `"1.0"` compatibility.
- **Zero-Argument Demo Invariance:** Legacy zero-argument execution matches M6 baseline output byte-for-byte in both text and JSON formats.
---

## Graph Projection and Multigraph Serialization (Milestone 8)

The existing DFS and bounded simple-path algorithms (`traversal.py`) use explicit stacks rather
than Python recursion, preserving deterministic neighbor order while allowing
deep modeled chains. BFS remains unchanged.

`DirectedGraph` is the M1–M7 simple graph and retains one representative edge
per ordered endpoint pair. `MultiDirectedGraph` (`multigraph.py`) is an M8 keyed multigraph:
each eligible `AttackTransition` is represented independently using its UUID
as the edge key. Multigraph traversal is intentionally deferred.

`GraphProjection.to_multigraph()` (`graph_projection.py`) applies the same `HOST`/`SERVICE` endpoint and
self-loop/rejected-transition policies without applying simple-graph collision
selection. M8 security records can be serialized through
`security_serialization.py`; canonical JSON sorts keys, normalizes aware
timestamps to UTC, preserves independent input/domain/report schema versions,
and rejects unsupported or prohibited secret values.

---

## Scope-Enforced Network Discovery and XML Parsing (Milestone 9)

Implemented in `src/attack_path_analyzer/discovery/` (`scope.py`, `parser.py`, `adapters.py`, `synthesizer.py`, `engine.py`):

- **Literal IP/CIDR Authorization (`CollectionScope`):** Normalizes IPv4 and IPv6 addresses and CIDR networks using `ipaddress`, never performs DNS resolution, rejects bare hostnames, and evaluates `excluded_networks` before `included_networks` so exclusions always take precedence (`validate_target` raises `OutOfScopeTargetError` fail-closed).
- **Safe Nmap XML Parsing (`parse_nmap_xml`):** Enforces byte-size bounds (`DiscoveryConfig.max_xml_size_bytes`), rejects DTD/XML entity declarations, and normalizes port (`open`, `closed`, `filtered`, `unfiltered`, `open|filtered`) and host responsiveness states.
- **Controlled Adapters:** `SimulatedDiscoveryAdapter` replays local XML artifacts offline; `SocketDiscoveryAdapter` performs bounded TCP connect checks; `NmapDiscoveryAdapter` invokes `nmap` via `subprocess.run(..., shell=False)` with fixed flags (`-n`, `-oX -`, `--host-timeout`, `-sT`/`-sU`, `-p`) over `CollectionScope`-validated literal IP targets only.
- **Epistemic Boundary (`synthesize_discovery_bundle`):** Produces Level 1 (`Observation`, `Evidence`) and Level 2 (`Asset`, `Host`, `Service`) records with deterministic UUIDv4 identifiers (`generate_deterministic_uuid4`) and emits zero `Finding` or `AttackTransition` records.

---

## Host Assessment Boundary (Milestone 10)

Implemented in `src/attack_path_analyzer/host_assessment/` (`adapters.py`, `windows.py`, `synthesizer.py`, `engine.py`):

M10 host assessment remains separate from graph construction. It normalizes
local system identity, network interfaces, installed software, services,
hardware metrics, and non-secret account/privilege metadata into M8
observations, evidence, assets, hosts, and services. It emits no `Finding` or
`AttackTransition` records. `SimulatedSystemAdapter` provides deterministic
offline fixture replay; `WindowsSystemAdapter` uses read-only Windows IP
Helper, Registry (`KEY_READ`), and Service Control Manager query APIs and does
not collect credentials, environment variables, process command lines, or
personal files.

---

## Vulnerability Intelligence and Contextual Correlation (Milestone 11)

Implemented in `src/attack_path_analyzer/vulnerability/` (`cpe.py`, `version.py`, `nvd.py`, `cisa.py`, `cache.py`, `correlator.py`, `synthesizer.py`, `engine.py`):

- **Product & CPE 2.3 Identification (`cpe.py`):** `normalize_name()` strips trademark symbols and collapses whitespace/casing for lookup against `CpeAliasRegistry`. Unknown products remain unresolved (never guessed with wildcards), and multi-candidate matches preserve explicit `AMBIGUOUS` status.
- **Multi-Family Version Evaluation (`version.py`):** Evaluates version boundaries (`versionStartIncluding`/`Excluding`, `versionEndIncluding`/`Excluding`, exact match) across SemVer, OpenSSL/OpenSSH patch formats, Windows 4-part builds, Linux package versions, and CalVer, returning `INDETERMINATE` / `INDETERMINATE_BACKPORT` rather than guessing when comparisons cannot be proven.
- **Contextual NVD Configuration Tree & KEV Evaluation (`correlator.py`):** Recursively evaluates nested NVD `AND`/`OR` configuration nodes and `negate` flags under three-valued logic (`APPLICABLE`, `NOT_APPLICABLE`, `INDETERMINATE`), checking non-vulnerable environmental prerequisites against `AssessmentInventoryContext` and enriching matches with CISA KEV metadata.
- **Transactional Cache & Unverified Synthesis (`cache.py`, `synthesizer.py`):** `SqliteVulnerabilityCache` stores normalized advisories/KEV entries locally in SQLite; `synthesize_findings_bundle` maps matches to deterministic `Finding` and advisory `Evidence` records while strictly retaining `VerificationStatus.UNVERIFIED` and generating zero `AttackTransition` records.

---

## Attack Transition Builder and Real-World Evidence Integration (Milestone 12)

Milestone 12 integrates discovered network topology (M9), host assessment records (M10),
and vulnerability correlation findings (M11) with the M8 security graph architecture.
It synthesizes evidence-backed attack transitions, evaluates propositional conditions across
a 3-stage lifecycle under 3-valued Kleene logic, and constructs validated, immutable attack paths.

### 1. Reachability Classification and Eligibility

Candidate transitions are evaluated against strict reachability rules:
- **Class 1 (Direct Scanner Vantage):** Source host has an explicit operator `AssessmentEntryPoint` and target service port is observed open. Inferred reachability confidence is `MEDIUM`.
- **Class 2 (Explicit Routing Configuration):** Configured network route between subnets (reserved).
- **Class 3 (Same-Subnet Inference):** Source and target hosts have observed interfaces in the same IPv4 CIDR subnet. Strictly assigned `ConfidenceLevel.LOW`; cannot independently authorize exploitation without open-port evidence.
- **Class 4 (Unknown Cross-Subnet):** Different subnets without routing configuration. Candidate is rejected fail-closed with reason `unknown_cross_subnet_reachability`.

For `NETWORK_SERVICE_EXPLOIT` transitions, candidate eligibility requires:
1. Valid source and destination assets (self-loops prohibited).
2. Service port observed open (filtered/closed ports rejected without mutating observations).
3. Vulnerability finding status is confirmed.
4. CVSS attack vector is Network (`AV:N`).
5. Supported reachability relationship (Class 1 or Class 3).

### 2. Three-Valued Kleene Propositional Logic

Transition conditions are evaluated using three-valued Kleene logic over \(\{\text{True}, \text{False}, \text{Unknown} (\text{None})\}\):
- \(\mathbf{not} \text{ None} \to \text{None}\)
- \(\text{True } \mathbf{and} \text{ None} \to \text{None}\), \(\text{False } \mathbf{and} \text{ None} \to \text{False}\)
- \(\text{True } \mathbf{or} \text{ None} \to \text{True}\), \(\text{False } \mathbf{or} \text{ None} \to \text{None}\)

### 3. Three-Stage Transition Lifecycle

- **Stage A (Synthesis):** Newly synthesized transitions have `evaluation_status = NOT_EVALUATED` and `verification_status = UNVERIFIED`. Initial provenance records are bound with status `INCOMPLETE` for unobserved defensive controls.
- **Stage B (Open-World Baseline Evaluation):** Unobserved defensive variables (`firewall_blocked`, `exploit_mitigated`) evaluate to `None` (Unknown). Propositional condition evaluates to `None` \(\to\) `TransitionEvaluationStatus.EVALUATION_INCOMPLETE`. Paths remain structural-only (`is_conditionally_feasible = False`).
- **Stage C (Scenario Evaluation):** Explicit scenario variables are supplied. If scenario values contradict empirical observations, `EvaluationConflictError` is raised fail-closed. If all conditions evaluate to `True`, status becomes `CONDITIONS_SATISFIED` (`is_conditionally_feasible = True`).

### 4. Deterministic UUID Generation

All transition and path UUIDs are generated deterministically using SHA-256 namespace hashing:
- For transitions: `SHA256(assessment_id || category || source_asset_id || target_asset_id || finding_id)`
- For paths: `SHA256(assessment_id || transition_ids || node_sequence)`
- RFC 4122 compliance is enforced by setting `time_hi_and_version = (b[6] & 0x0f) | 0x40` (Version 4) and `clock_seq_hi_and_reserved = (b[8] & 0x3f) | 0x80` (Variant 1).

### 5. Path Construction and Validation

- **PathHop:** Immutable, frozen dataclass capturing a directed hop between projected graph nodes, its representative transition, alternative transitions, and supporting findings/evidence.
- **TraceableAttackPath:** Immutable, frozen dataclass capturing an end-to-end attack path, sequence of hops, node sequence, and derived aggregates.
- **Decoupled Verification:** `path_verified` is strictly `False`. Verification requires external active testing.
- **Three-Layer Validation:**
  - *Layer 1 (Hop-level):* Validates node IDs and transition endpoints in `PathHop`.
  - *Layer 2 (Path-level):* Validates consecutive hop chaining and aggregate integrity in `TraceableAttackPath`.
  - *Layer 3 (Pipeline-level):* Public entry points (`filter_feasible_paths`, `serialize_attack_path`, `export_assessment_bundle`) validate edge existence and endpoint projection against `GraphProjection`, rejecting forged paths fail-closed.

### 6. Complexity Analysis

| Operation | Time Complexity | Space Complexity |
|---|---|---|
| Candidate Discovery | \(O(\|F\| \cdot (\|A\| + \|H\| + \|S\| + \|O\|))\) | \(O(\|C\|)\) |
| Transition Synthesis | \(O(\|C\| \log \|C\|)\) | \(O(\|T\|)\) |
| AST Condition Evaluation | \(O(\|V_{\text{AST}}\|)\) | \(O(\text{depth})\) |
| Path Tracing & Hop Validation | \(O(K \cdot L \cdot \|E_{\text{multigraph}}\|)\) | \(O(K \cdot L)\) |
| Feasibility Filtering | \(O(K \cdot L)\) | \(O(K)\) |
| Bundle Export Serialization | \(O(\|R\| + K \cdot L)\) | \(O(\|R\| + K \cdot L)\) |

---

## Risk Scoring, Aggregation, and Prioritization (Milestone 13)

Implemented in `src/attack_path_analyzer/risk_scoring/` (`models.py`, `scoring.py`, `aggregation.py`, `coverage.py`, `resolver.py`, `canonical.py`):

- **Seven Mutually Exclusive Lifecycle Views (`RiskView`):** Classifies finding, transition, and path scores into `accepted`, `potential_unverified`, `potential_incomplete`, `structural`, `blocked`, `scenario`, and `rejected`. Because M12 enforces `TraceableAttackPath.path_verified == False`, traced attack paths never qualify for `accepted` (`accepted_eligible=False`).
- **Path Precedence & Bottleneck Aggregation (`scoring.py`):** Under `m13-v2` (Revision 7), `score_attack_path` selects one authoritative view per logical path (`REJECTED > SCENARIO > BLOCKED > STRUCTURAL > POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED`) and aggregates hop-level scores without conflating unverified findings with confirmed risk.
- **View-Isolated Assessment Summary & Coverage (`aggregation.py`, `coverage.py`):** `build_assessment_risk_summary` computes bounded `(minimum, maximum)` technical and business intervals independently per `(view, dimension)` bucket (`_compute_maxima_for_bucket`), derives per-asset summaries, and runs `evaluate_coverage` to track observation coverage states conservatively.
- **Deterministic Multi-Key Prioritization (`prioritize_risks`):** Filters scores strictly to one `RiskView` with finite bounds and orders them by `(-state_rank, -score_max, -conf_rank, -verif_rank, -bottleneck, hop_count, score_id)`.

---

## Defensive Mitigation Simulation and Remediation Ranking (Milestone 14)

Implemented in `src/attack_path_analyzer/remediation/` (`models.py`, `grouping.py`, `simulator.py`, `comparator.py`, `recommender.py`, `reporting.py`):

- **Logical-Path Grouping (`grouping.py`):** `group_path_scores_by_logical_path` groups path `RiskScore` records by `(assessment_id, path_id)` and selects `dominant_score` using M13 Revision 7 precedence so diagnostic/view records are never double-counted.
- **Non-Destructive What-If Simulation (`simulator.py`):** Evaluates a combined `DomainMitigationScenario` of five action types (`FIREWALL_BLOCK`, `PATCH_FINDING`, `DISABLE_SERVICE`, `ISOLATE_ASSET`, `CONDITION_OVERRIDE`) without mutating baseline M8–M13 records. Rejects conflicting condition overrides (`MitigationConflictError`) and enforces service-asset granularity on `DISABLE_SERVICE`.
- **Mitigated Re-Projection & Truncation-Safe Reachability:** Constructs a mitigated `GraphProjection` using `mitigated_selector` (which promotes unblocked parallel alternatives over `CONDITIONS_NOT_SATISFIED` transitions), re-runs M12 `PathTracer.trace_paths`, checks per-pair enumeration completeness via `find_simple_paths(..., ignore_conditions=True).truncated` (marking unreached targets `REACHABILITY_UNKNOWN` whenever enumeration is truncated), and re-scores via M13 `m13-v2`.
- **Remediation Candidate Generation & Ranking (`recommender.py`):** `generate_candidate_mitigations` extracts candidate single-action mitigations from baseline paths/findings/services, simulates each independently, and `recommend_remediations` ranks them deterministically by `(-technical_peak_reduction, -business_peak_reduction, -paths_eliminated_or_blocked, action_type, action_id)`. Every comparison and recommendation retains `VerificationStatus.UNVERIFIED` and `SIMULATION_DISCLAIMER`.
