import unittest
from contextlib import redirect_stdout
from io import StringIO

from main import build_demo_graph, main
from src.attack_path_analyzer import Edge


class DemoTests(unittest.TestCase):
    def test_demo_graph_has_expected_size_and_roles(self) -> None:
        graph = build_demo_graph()
        self.assertEqual(graph.vertex_count, 6)
        self.assertEqual(graph.edge_count, 6)
        self.assertTrue(graph.get_node("Internet").is_entry_point)
        self.assertTrue(graph.get_node("Student-DB").is_protected_target)

    def test_demo_graph_has_expected_directed_edges(self) -> None:
        graph = build_demo_graph()
        expected_edges = {
            Edge("Internet", "Lab-PC"),
            Edge("Lab-PC", "Lab-Server"),
            Edge("Lab-Server", "App-Server"),
            Edge("Lab-Server", "Backup-Server"),
            Edge("App-Server", "Student-DB"),
            Edge("Backup-Server", "Student-DB"),
        }
        self.assertEqual(set(graph.edges()), expected_edges)
        self.assertFalse(graph.has_edge("Lab-PC", "Internet"))

    def test_main_prints_summary(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            main()
        rendered = output.getvalue()
        self.assertIn("Simulated network graph", rendered)
        self.assertIn("Directed edges:", rendered)
        self.assertIn("Vertices: 6", rendered)
        self.assertIn("Edges: 6", rendered)

    def test_main_prints_attack_path_analysis(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            main()
        rendered = output.getvalue()
        self.assertIn("Reachable nodes from Internet (BFS order):", rendered)
        self.assertIn("Shortest path to Student-DB (4 hops):", rendered)
        self.assertIn("Internet -> Lab-PC -> Lab-Server -> App-Server -> Student-DB", rendered)
        self.assertIn("Enumerated simple attack paths (2 found, truncated=False):", rendered)
        self.assertIn("Path 1 (4 edges): Internet -> Lab-PC -> Lab-Server -> App-Server -> Student-DB", rendered)
        self.assertIn("Path 2 (4 edges): Internet -> Lab-PC -> Lab-Server -> Backup-Server -> Student-DB", rendered)

    def test_main_prints_critical_component_analysis(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            main()
        rendered = output.getvalue()
        self.assertIn("Critical-node analysis (4 candidates evaluated):", rendered)
        self.assertIn("- Node Lab-PC: CRITICAL (impact=1, lost targets: [Student-DB])", rendered)
        self.assertIn("- Node Lab-Server: CRITICAL (impact=1, lost targets: [Student-DB])", rendered)
        self.assertIn("- Node App-Server: non-critical (impact=0, lost targets: [none])", rendered)
        self.assertIn("- Node Backup-Server: non-critical (impact=0, lost targets: [none])", rendered)
        self.assertIn("Critical-edge analysis (6 candidates evaluated):", rendered)
        self.assertIn("- Edge Internet -> Lab-PC: CRITICAL (impact=1, lost targets: [Student-DB])", rendered)
        self.assertIn("- Edge Lab-PC -> Lab-Server: CRITICAL (impact=1, lost targets: [Student-DB])", rendered)
        self.assertIn("- Edge App-Server -> Student-DB: non-critical (impact=0, lost targets: [none])", rendered)
        self.assertIn("- Edge Backup-Server -> Student-DB: non-critical (impact=0, lost targets: [none])", rendered)
        self.assertIn("- Edge Lab-Server -> App-Server: non-critical (impact=0, lost targets: [none])", rendered)
        self.assertIn("- Edge Lab-Server -> Backup-Server: non-critical (impact=0, lost targets: [none])", rendered)

    def test_main_prints_mitigation_analysis(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            main()
        rendered = output.getvalue()
        self.assertIn("Defensive mitigation scenario (simulated):", rendered)
        self.assertIn("Disabled edges: ['Lab-PC -> Lab-Server']", rendered)
        self.assertIn("Mitigation comparison results:", rendered)
        self.assertIn("Baseline reachable protected targets: ['Student-DB']", rendered)
        self.assertIn("Mitigated reachable protected targets: []", rendered)
        self.assertIn("Targets newly unreachable (lost): ['Student-DB']", rendered)
        self.assertIn("Residual reachable targets (retained): []", rendered)
        self.assertIn("Baseline simple paths: 2 (truncated=False)", rendered)
        self.assertIn("Mitigated simple paths: 0 (truncated=False)", rendered)
        self.assertIn("Removed simple paths: 2", rendered)
        self.assertIn("Reachability reduced: True", rendered)
        self.assertIn("Note: Results represent simulated graph model analysis only", rendered)


class CLITests(unittest.TestCase):
    """Test Milestone 6 command-line interface execution, flags, and error codes."""

    def test_cli_demo_flag(self) -> None:
        out = StringIO()
        with redirect_stdout(out):
            code = main(["--demo"])
        self.assertEqual(code, 0)
        self.assertIn("Simulated network graph", out.getvalue())

    def test_cli_input_flag_text_format(self) -> None:
        out = StringIO()
        with redirect_stdout(out):
            code = main(["-i", "examples/enterprise_network.json", "-f", "text"])
        self.assertEqual(code, 0)
        rendered = out.getvalue()
        self.assertIn("Corporate Branch Office Network Model", rendered)
        self.assertIn("Graph Summary", rendered)
        self.assertIn("Reachability Analysis", rendered)

    def test_cli_input_flag_json_format_is_pure_json(self) -> None:
        import json

        out = StringIO()
        with redirect_stdout(out):
            code = main(["-i", "examples/enterprise_network.json", "-f", "json"])
        self.assertEqual(code, 0)
        rendered = out.getvalue().strip()
        data = json.loads(rendered)
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["verification_status"], "not_verified")
        self.assertEqual(data["title"], "Corporate Branch Office Network Model")
        self.assertEqual(data["graph_summary"]["node_count"], 8)

    def test_cli_output_redirection(self) -> None:
        import json
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
            tmp_path = tmp.name

        try:
            out = StringIO()
            with redirect_stdout(out):
                code = main([
                    "-i", "examples/enterprise_network.json",
                    "-f", "json",
                    "-o", tmp_path,
                ])
            self.assertEqual(code, 0)
            self.assertEqual(out.getvalue(), "")  # stdout should be empty
            with open(tmp_path, "r", encoding="utf-8") as f:
                content = f.read()
            data = json.loads(content)
            self.assertEqual(data["graph_summary"]["node_count"], 8)
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_cli_max_paths_and_max_depth_limits(self) -> None:
        import json

        out = StringIO()
        with redirect_stdout(out):
            code = main([
                "-i", "examples/enterprise_network.json",
                "-f", "json",
                "--max-paths", "2",
                "--max-depth", "3",
            ])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["path_analysis"]["max_paths"], 2)
        self.assertEqual(data["path_analysis"]["max_depth"], 3)
        self.assertLessEqual(len(data["path_analysis"]["paths"]), 2)

    def test_cli_mutually_exclusive_input_and_demo(self) -> None:
        from contextlib import redirect_stderr

        err = StringIO()
        with redirect_stderr(err):
            code = main(["-i", "examples/enterprise_network.json", "--demo"])
        self.assertEqual(code, 2)
        self.assertIn("mutually exclusive", err.getvalue().lower())

    def test_cli_missing_input_file_exits_code_2(self) -> None:
        from contextlib import redirect_stderr

        err = StringIO()
        with redirect_stderr(err):
            code = main(["-i", "nonexistent_network_file.json"])
        self.assertEqual(code, 2)
        self.assertIn("file error", err.getvalue().lower())

    def test_cli_malformed_json_input_exits_code_2(self) -> None:
        import tempfile
        from contextlib import redirect_stderr
        from pathlib import Path

        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
            tmp.write("{ invalid json syntax")
            tmp_path = tmp.name

        try:
            err = StringIO()
            with redirect_stderr(err):
                code = main(["-i", tmp_path])
            self.assertEqual(code, 2)
            self.assertIn("json syntax error", err.getvalue().lower())
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_cli_semantic_validation_error_exits_code_1(self) -> None:
        import json
        import tempfile
        from contextlib import redirect_stderr
        from pathlib import Path

        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as tmp:
            tmp.write(
                json.dumps({
                    "schema_version": "1.0",
                    "nodes": [{"id": "N1", "label": "N1", "node_type": "srv"}],
                    "edges": [{"source": "N1", "target": "Nonexistent"}],
                })
            )
            tmp_path = tmp.name

        try:
            err = StringIO()
            with redirect_stderr(err):
                code = main(["-i", tmp_path])
            self.assertEqual(code, 1)
            self.assertIn("validation error", err.getvalue().lower())
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_cli_negative_limits_exit_code_2(self) -> None:
        from contextlib import redirect_stderr

        err = StringIO()
        with redirect_stderr(err):
            code = main(["--max-paths", "0"])
        self.assertEqual(code, 2)

        err2 = StringIO()
        with redirect_stderr(err2):
            code2 = main(["--max-depth", "-1"])
        self.assertEqual(code2, 2)

    def test_cli_unknown_flag_exits_code_2(self) -> None:
        from contextlib import redirect_stderr

        err = StringIO()
        with redirect_stderr(err):
            code = main(["--unrecognized-option"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
