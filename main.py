"""Demonstrate the simulated directed graph foundation, traversal, analysis, reporting, and CLI."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Sequence

from src.attack_path_analyzer import (
    AnalysisConfiguration,
    DirectedGraph,
    Edge,
    MitigationScenario,
    Node,
    analyze_critical_edges,
    analyze_critical_nodes,
    bfs_reachable,
    bfs_shortest_path,
    build_analysis_report,
    compare_mitigation,
    find_simple_paths,
    load_network_from_json,
    render_json_report,
    render_text_report,
    run_analysis_pipeline,
)

_IDENTIFIER_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def build_demo_graph() -> DirectedGraph:
    """Build the deterministic simulated network for the project demo."""
    graph = DirectedGraph(
        [
            Node("Internet", "Internet", "external", is_entry_point=True),
            Node("Lab-PC", "Lab PC", "workstation"),
            Node("Lab-Server", "Lab Server", "server"),
            Node("App-Server", "Application Server", "server"),
            Node("Backup-Server", "Backup Server", "server"),
            Node(
                "Student-DB",
                "Student Database",
                "database",
                is_protected_target=True,
                sensitivity="high",
            ),
        ]
    )
    for source, target in (
        ("Internet", "Lab-PC"),
        ("Lab-PC", "Lab-Server"),
        ("Lab-Server", "App-Server"),
        ("Lab-Server", "Backup-Server"),
        ("App-Server", "Student-DB"),
        ("Backup-Server", "Student-DB"),
    ):
        graph.add_edge(source, target)
    return graph


def _run_demo() -> None:
    """Execute the full legacy M1-M5 demonstration output stream."""
    graph = build_demo_graph()
    print("Simulated network graph")
    print("Nodes:")
    for node_id in graph.node_ids():
        node = graph.get_node(node_id)
        print(
            f"- {node.id}: {node.label} "
            f"(type={node.node_type}, entry={node.is_entry_point}, "
            f"protected_target={node.is_protected_target})"
        )
    print("Directed edges:")
    for edge in graph.edges():
        print(f"- {edge.source} -> {edge.target}")
    print(f"Vertices: {graph.vertex_count}")
    print(f"Edges: {graph.edge_count}")

    # Milestone 2: Traversal and Simple Attack-Path Analysis
    entry_node = "Internet"
    target_node = "Student-DB"
    reachable = bfs_reachable(graph, entry_node)
    print(f"\nReachable nodes from {entry_node} (BFS order):")
    print(" -> ".join(reachable))

    shortest = bfs_shortest_path(graph, entry_node, target_node)
    print(f"\nShortest path to {target_node} ({len(shortest) - 1} hops):" if shortest else "\nNo path to target")
    if shortest:
        print(" -> ".join(shortest))

    enumeration = find_simple_paths(graph, entry_node, target_node)
    print(f"\nEnumerated simple attack paths ({len(enumeration.paths)} found, truncated={enumeration.truncated}):")
    for idx, path in enumerate(enumeration.paths, 1):
        print(f"  Path {idx} ({len(path) - 1} edges): {' -> '.join(path)}")

    # Milestone 3: Critical-Node and Critical-Edge Analysis
    critical_nodes = analyze_critical_nodes(graph)
    print(f"\nCritical-node analysis ({len(critical_nodes)} candidates evaluated):")
    for node_impact in critical_nodes:
        status = "CRITICAL" if node_impact.is_critical else "non-critical"
        lost = ", ".join(node_impact.lost_targets) if node_impact.lost_targets else "none"
        print(
            f"  - Node {node_impact.node_id}: {status} "
            f"(impact={node_impact.impact_count}, lost targets: [{lost}])"
        )

    critical_edges = analyze_critical_edges(graph)
    print(f"\nCritical-edge analysis ({len(critical_edges)} candidates evaluated):")
    for edge_impact in critical_edges:
        status = "CRITICAL" if edge_impact.is_critical else "non-critical"
        lost = ", ".join(edge_impact.lost_targets) if edge_impact.lost_targets else "none"
        print(
            f"  - Edge {edge_impact.source} -> {edge_impact.target}: {status} "
            f"(impact={edge_impact.impact_count}, lost targets: [{lost}])"
        )

    # Milestone 4: Defensive Mitigation Analysis (Simulated)
    mitigation_scenario = MitigationScenario(
        disabled_edges=[Edge("Lab-PC", "Lab-Server")]
    )
    comparison = compare_mitigation(graph, mitigation_scenario)
    print("\nDefensive mitigation scenario (simulated):")
    print(f"  Disabled edges: {[f'{e.source} -> {e.target}' for e in comparison.scenario.disabled_edges]}")
    print(f"  Disabled nodes: {list(comparison.scenario.disabled_nodes) if comparison.scenario.disabled_nodes else 'none'}")
    print("Mitigation comparison results:")
    print(f"  Baseline reachable protected targets: {list(comparison.baseline_targets)}")
    print(f"  Mitigated reachable protected targets: {list(comparison.mitigated_targets)}")
    print(f"  Targets newly unreachable (lost): {list(comparison.lost_targets)}")
    print(f"  Residual reachable targets (retained): {list(comparison.retained_targets)}")
    print(f"  Baseline simple paths: {len(comparison.baseline_paths)} (truncated={comparison.baseline_truncated})")
    print(f"  Mitigated simple paths: {len(comparison.mitigated_paths)} (truncated={comparison.mitigated_truncated})")
    print(f"  Removed simple paths: {len(comparison.removed_paths)}")
    print(f"  Reachability reduced: {comparison.reachability_reduced}")
    print("  Note: Results represent simulated graph model analysis only (not verified on live network).")

    # Milestone 5: Reporting
    reachable_from_entry = tuple(
        nid
        for nid in bfs_reachable(graph, entry_node)
        if graph.get_node(nid).is_protected_target
    )
    report = build_analysis_report(
        graph,
        title="Cybersecurity Attack-Path Analysis Report",
        baseline_reachable_targets=reachable_from_entry,
        shortest_paths=(shortest,) if shortest else (),
        path_enumeration=enumeration,
        path_max_paths=None,
        path_max_depth=None,
        critical_node_analysis=critical_nodes,
        critical_edge_analysis=critical_edges,
        mitigation_comparison=comparison,
    )

    print("\n" + "=" * 72)
    print("Milestone 5: Structured Analysis Report")
    print("=" * 72)
    text_report = render_text_report(report)
    print(text_report)

    # JSON report: verify it parses and print it clearly labelled
    json_report = render_json_report(report)
    json.loads(json_report)  # validation: raises on malformed JSON
    print("=" * 72)
    print("JSON Report")
    print("=" * 72)
    print(json_report)


def _build_parser() -> argparse.ArgumentParser:
    """Construct the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Cybersecurity Attack-Path and Network Weakness Analyzer",
    )
    parser.add_argument(
        "-i",
        "--input",
        dest="input",
        help="Path to offline simulated network JSON file",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the built-in 6-node demonstration network",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "both"],
        default=None,
        help="Output format: text report, json report, or both",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output",
        help="Path to output file (default: stdout)",
    )
    parser.add_argument(
        "--max-paths",
        type=int,
        default=None,
        help="Maximum simple attack paths to enumerate (positive integer)",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=None,
        help="Maximum attack path depth in edges (non-negative integer)",
    )
    parser.add_argument(
        "-c",
        "--context",
        nargs="*",
        default=None,
        metavar="IDENT",
        help="Active condition identifiers (omitted: document context, empty: clear context)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point supporting legacy demonstration and configurable CLI execution."""
    if argv is None or len(argv) == 0:
        _run_demo()
        return 0

    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    if args.input and args.demo:
        sys.stderr.write("Error: --input and --demo are mutually exclusive.\n")
        return 2

    if not args.input and not args.demo:
        args.demo = True

    if args.max_paths is not None and args.max_paths <= 0:
        sys.stderr.write("Error: --max-paths must be a positive integer (> 0).\n")
        return 2

    if args.max_depth is not None and args.max_depth < 0:
        sys.stderr.write("Error: --max-depth must be a non-negative integer (>= 0).\n")
        return 2

    # CLI context validation
    cli_context: frozenset[str] | None = None
    if args.context is not None:
        for ident in args.context:
            if (
                not isinstance(ident, str)
                or not ident.strip()
                or not _IDENTIFIER_REGEX.match(ident)
                or len(ident) > 64
            ):
                sys.stderr.write(f"Context error: Invalid identifier '{ident}'\n")
                return 1
        cli_context = frozenset(args.context)

    fmt = args.format
    if fmt is None:
        fmt = "both" if args.demo else "text"

    # Ingestion
    metadata = None
    loaded_context: frozenset[str] | None = None
    if args.demo:
        # If user explicitly passed `--demo` with default format 'both' and no overrides,
        # run the full legacy demo to preserve complete walkthrough output
        if (
            fmt == "both"
            and not args.output
            and args.max_paths is None
            and args.max_depth is None
            and args.context is None
        ):
            _run_demo()
            return 0
        graph = build_demo_graph()
        scenario = MitigationScenario(
            disabled_edges=[Edge("Lab-PC", "Lab-Server")]
        )
    else:
        try:
            loaded = load_network_from_json(args.input)
        except (FileNotFoundError, OSError) as exc:
            sys.stderr.write(f"File error: {exc}\n")
            return 2
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"JSON syntax error: {exc}\n")
            return 2
        except (ValueError, KeyError, TypeError) as exc:
            sys.stderr.write(f"Validation error: {exc}\n")
            return 1
        graph = loaded.graph
        scenario = loaded.scenario
        metadata = loaded.metadata
        loaded_context = loaded.context

    # Context resolution: CLI context > document context > empty fallback
    resolved_context: frozenset[str]
    if cli_context is not None:
        resolved_context = cli_context
    elif loaded_context is not None:
        resolved_context = loaded_context
    else:
        resolved_context = frozenset()

    # Orchestration
    effective_max_paths = args.max_paths if args.max_paths is not None else 100
    config = AnalysisConfiguration(
        max_paths=effective_max_paths,
        max_depth=args.max_depth,
        context=resolved_context,
    )
    try:
        report = run_analysis_pipeline(
            graph=graph,
            scenario=scenario,
            config=config,
            metadata=metadata,
            context=resolved_context,
        )
    except (ValueError, KeyError, TypeError) as exc:
        sys.stderr.write(f"Analysis error: {exc}\n")
        return 1

    # Formatting
    if fmt == "json":
        output_str = render_json_report(report) + "\n"
    elif fmt == "text":
        output_str = render_text_report(report) + "\n"
    else:  # "both"
        text_rep = render_text_report(report)
        json_rep = render_json_report(report)
        output_str = f"{text_rep}\n\n{'=' * 72}\nJSON Report\n{'=' * 72}\n{json_rep}\n"

    # Emission
    if args.output:
        try:
            out_path = Path(args.output)
            if out_path.parent:
                out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(output_str)
        except OSError as exc:
            sys.stderr.write(f"Output write error: {exc}\n")
            return 2
    else:
        sys.stdout.write(output_str)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
