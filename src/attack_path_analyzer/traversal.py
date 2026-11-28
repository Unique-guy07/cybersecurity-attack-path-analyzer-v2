"""Directed graph traversal algorithms and simple attack-path enumeration."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .conditions import evaluate_condition
from .graph import DirectedGraph


@dataclass(frozen=True, slots=True)
class PathEnumerationResult:
    """Structured result for bounded simple path enumeration."""

    paths: tuple[tuple[str, ...], ...]
    truncated: bool
    warning: str | None = None


def bfs_reachable(
    graph: DirectedGraph,
    source: str,
    *,
    context: frozenset[str] | set[str] | None = None,
) -> tuple[str, ...]:
    """Return all node IDs reachable from source in deterministic BFS order.

    The source itself is the first element of the returned tuple (0-edge reachability).
    Transitions along edges are filtered by active condition passability under context.

    Raises:
        KeyError: If source is not present in graph.
        TypeError: If context has an invalid type.
    """
    graph._require_existing_node(source)
    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    visited: set[str] = {source}
    queue: deque[str] = deque([source])
    result: list[str] = []

    while queue:
        current = queue.popleft()
        result.append(current)
        for neighbor in graph.outgoing_neighbors(current):
            edge = graph.get_edge(current, neighbor)
            if neighbor not in visited and evaluate_condition(edge.condition, active_context):
                visited.add(neighbor)
                queue.append(neighbor)

    return tuple(result)


def bfs_shortest_path(
    graph: DirectedGraph,
    source: str,
    target: str,
    *,
    context: frozenset[str] | set[str] | None = None,
) -> tuple[str, ...] | None:
    """Return the shortest directed simple path from source to target by edge count.

    Uses a queue of node IDs and a predecessor map.
    Ties between shortest paths of equal length are broken deterministically by
    visiting outgoing neighbors in lexicographical order.
    Transitions along edges are filtered by active condition passability under context.

    Returns:
        tuple[str, ...] containing the sequence of node IDs from source to target,
        or None if target is unreachable from source.

    Raises:
        KeyError: If source or target is not present in graph.
        TypeError: If context has an invalid type.
    """
    graph._require_existing_node(source)
    graph._require_existing_node(target)
    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    if source == target:
        return (source,)

    queue: deque[str] = deque([source])
    predecessors: dict[str, str | None] = {source: None}

    while queue:
        current = queue.popleft()
        if current == target:
            break

        for neighbor in graph.outgoing_neighbors(current):
            edge = graph.get_edge(current, neighbor)
            if neighbor not in predecessors and evaluate_condition(edge.condition, active_context):
                predecessors[neighbor] = current
                queue.append(neighbor)

    if target not in predecessors:
        return None

    # Reconstruct path from predecessors map
    path: list[str] = []
    curr: str | None = target
    while curr is not None:
        path.append(curr)
        curr = predecessors[curr]
    path.reverse()
    return tuple(path)


def dfs_traversal(
    graph: DirectedGraph,
    source: str,
    *,
    context: frozenset[str] | set[str] | None = None,
) -> tuple[str, ...]:
    """Return all node IDs reachable from source in deterministic DFS preorder.

    Handles cycles safely using a global visited set. Outgoing neighbors are
    visited in lexicographical order. Transitions along edges are filtered
    by active condition passability under context.

    Raises:
        KeyError: If source is not present in graph.
        TypeError: If context has an invalid type.
    """
    graph._require_existing_node(source)
    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    visited: set[str] = set()
    result: list[str] = []
    stack: list[str] = [source]

    while stack:
        node_id = stack.pop()
        if node_id in visited:
            continue
        visited.add(node_id)
        result.append(node_id)
        neighbors = graph.outgoing_neighbors(node_id)
        for neighbor in reversed(neighbors):
            edge = graph.get_edge(node_id, neighbor)
            if neighbor not in visited and evaluate_condition(edge.condition, active_context):
                stack.append(neighbor)
    return tuple(result)


def find_simple_paths(
    graph: DirectedGraph,
    source: str,
    target: str,
    *,
    context: frozenset[str] | set[str] | None = None,
    max_paths: int | None = 100,
    max_depth: int | None = None,
    ignore_conditions: bool = False,
) -> PathEnumerationResult:
    """Enumerate simple directed paths from source to target subject to resource limits.

    A simple path does not repeat any vertex.
    Path depth is strictly defined as the number of directed edges in the path.
    Edges with conditions that evaluate to False under context are pruned unless
    ignore_conditions is True.

    Parameters:
        graph: The directed graph to search.
        source: Node ID where paths begin.
        target: Node ID where paths end.
        context: Active condition identifiers.
        max_paths: Maximum number of simple paths to return. Must be positive if specified.
        max_depth: Maximum number of edges in a path. Must be non-negative if specified.
        ignore_conditions: If True, edge conditions are ignored to find all structural graph paths.

    Returns:
        PathEnumerationResult containing the tuple of paths, truncation flag, and warning.

    Raises:
        KeyError: If source or target is not in graph.
        ValueError: If max_paths <= 0 or max_depth < 0.
        TypeError: If context has an invalid type.
    """
    graph._require_existing_node(source)
    graph._require_existing_node(target)
    if context is not None and not isinstance(context, (frozenset, set)):
        raise TypeError(f"context must be a frozenset, set, or None, got {type(context).__name__}")
    active_context = frozenset(context) if context is not None else frozenset()

    if max_paths is not None and max_paths <= 0:
        raise ValueError("max_paths must be a positive integer")

    if max_depth is not None and max_depth < 0:
        raise ValueError("max_depth must be a non-negative integer")

    # Boundary case: source == target has exactly one simple path of 0 edges.
    if source == target:
        return PathEnumerationResult(
            paths=((source,),),
            truncated=False,
            warning=None,
        )

    # Boundary case: source != target but max_depth == 0.
    if max_depth == 0:
        # Any path to a different target requires >= 1 edge. Check if target is reachable under context.
        reachable = bfs_shortest_path(graph, source, target, context=active_context) is not None
        return PathEnumerationResult(
            paths=(),
            truncated=reachable,
            warning=(
                "Path enumeration reached maximum depth limit (0 edges). "
                "Additional paths exist beyond this depth."
                if reachable
                else None
            ),
        )

    collected_paths: list[tuple[str, ...]] = []
    current_path: list[str] = [source]
    path_visited: set[str] = {source}
    depth_truncated = False
    path_limit_reached = False

    def _can_reach_target(start_node: str) -> bool:
        if start_node == target:
            return True
        visited = set(path_visited)
        q = deque([start_node])
        visited.add(start_node)
        while q:
            curr = q.popleft()
            if curr == target:
                return True
            for nbr in graph.outgoing_neighbors(curr):
                edge = graph.get_edge(curr, nbr)
                if nbr not in visited and (ignore_conditions or evaluate_condition(edge.condition, active_context)):
                    visited.add(nbr)
                    q.append(nbr)
        return False

    stack: list[tuple[str, tuple[str, ...], int]] = [
        (source, graph.outgoing_neighbors(source), 0)
    ]

    while stack and not path_limit_reached:
        current, neighbors, next_index = stack[-1]
        if next_index >= len(neighbors):
            stack.pop()
            if current != source:
                path_visited.remove(current)
                current_path.pop()
            continue

        stack[-1] = (current, neighbors, next_index + 1)
        neighbor = neighbors[next_index]
        if neighbor in path_visited:
            continue

        edge = graph.get_edge(current, neighbor)
        if not ignore_conditions and not evaluate_condition(edge.condition, active_context):
            continue

        current_depth = len(current_path) - 1
        if max_depth is not None and current_depth + 1 > max_depth:
            if not depth_truncated and _can_reach_target(neighbor):
                depth_truncated = True
            continue

        current_path.append(neighbor)
        if neighbor == target:
            collected_paths.append(tuple(current_path))
            current_path.pop()
            if max_paths is not None and len(collected_paths) > max_paths:
                path_limit_reached = True
        else:
            path_visited.add(neighbor)
            stack.append((neighbor, graph.outgoing_neighbors(neighbor), 0))

    if path_limit_reached and depth_truncated:
        return PathEnumerationResult(
            paths=tuple(collected_paths[:max_paths]),
            truncated=True,
            warning=(
                f"Path enumeration limit reached ({max_paths} paths). "
                f"Additional paths were also truncated by maximum depth limit ({max_depth} edges)."
            ),
        )

    if path_limit_reached:
        return PathEnumerationResult(
            paths=tuple(collected_paths[:max_paths]),
            truncated=True,
            warning=f"Path enumeration limit reached ({max_paths} paths). Additional paths exist.",
        )

    if depth_truncated:
        return PathEnumerationResult(
            paths=tuple(collected_paths),
            truncated=True,
            warning=(
                f"Path enumeration reached maximum depth limit ({max_depth} edges). "
                "Additional paths exist beyond this depth."
            ),
        )

    return PathEnumerationResult(
        paths=tuple(collected_paths),
        truncated=False,
        warning=None,
    )
