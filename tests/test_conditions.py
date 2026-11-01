"""Unit tests for safe AST propositional logic condition parsing, validation, and evaluation."""

import unittest

from src.attack_path_analyzer.conditions import (
    evaluate_condition,
    validate_condition_syntax,
)


class ConditionValidationTests(unittest.TestCase):
    """Test syntax validation, AST whitelist enforcement, and resource bounds."""

    def test_non_string_type_raises(self) -> None:
        for bad_val in (123, None, [], {}, 4.5, True):
            with self.assertRaises(TypeError):
                validate_condition_syntax(bad_val)  # type: ignore[arg-type]

    def test_empty_or_whitespace_raises(self) -> None:
        for blank in ("", "   ", "\t", "\n", " \n\t "):
            with self.assertRaises(ValueError):
                validate_condition_syntax(blank)

    def test_length_exceeding_256_raises(self) -> None:
        long_expr = "A" + " and A" * 45  # length > 256
        self.assertGreater(len(long_expr), 256)
        with self.assertRaises(ValueError):
            validate_condition_syntax(long_expr)

    def test_valid_identifiers(self) -> None:
        for ident in ("vpn", "_private", "CVE_2024_001", "A", "var123"):
            try:
                validate_condition_syntax(ident)
            except Exception as exc:
                self.fail(f"Valid identifier '{ident}' failed validation: {exc}")

    def test_identifier_exceeding_64_chars_raises(self) -> None:
        long_ident = "a" * 65
        with self.assertRaises(ValueError):
            validate_condition_syntax(long_ident)

    def test_reserved_python_keywords_rejected(self) -> None:
        for kw in ("def", "class", "import", "return", "lambda", "for", "while", "is", "in", "with"):
            with self.assertRaises(ValueError):
                validate_condition_syntax(kw)

    def test_boolean_literals_accepted(self) -> None:
        validate_condition_syntax("True")
        validate_condition_syntax("False")
        validate_condition_syntax("True and not False")

    def test_disallowed_constants_rejected(self) -> None:
        for bad_const in ("123", "'hello'", "None", "3.14"):
            with self.assertRaises(ValueError):
                validate_condition_syntax(bad_const)

    def test_disallowed_ast_constructs_rejected(self) -> None:
        forbidden = [
            "func()",
            "obj.attribute",
            "arr[0]",
            "a == b",
            "a < b",
            "a + b",
            "a & b",
            "a | b",
            "[x for x in y]",
            "lambda x: x",
        ]
        for expr in forbidden:
            with self.assertRaises(ValueError, msg=f"Expression '{expr}' should be rejected"):
                validate_condition_syntax(expr)

    def test_syntax_errors_raise_value_error(self) -> None:
        malformed = [
            "a and",
            "(a or",
            "a b",
            "not",
            "and a",
            "a or or b",
            "(a and b))",
        ]
        for expr in malformed:
            with self.assertRaises(ValueError, msg=f"Malformed expression '{expr}' should raise ValueError"):
                validate_condition_syntax(expr)

    def test_unmatched_parentheses_rejected(self) -> None:
        for expr in ("((A)", "(A and B))", ")A(", "(()"):
            with self.assertRaises(ValueError):
                validate_condition_syntax(expr)

    def test_ast_depth_boundary_depth_8_accepted(self) -> None:
        # Depth 1: A
        # Depth 2: not A
        # Depth 3: not not A
        # Depth 4: not not not A
        # Depth 5: not not not not A
        # Depth 6: not not not not not A
        # Depth 7: not not not not not not A
        # Depth 8: not not not not not not not A (7 nots + A = 1 + 7 = 8)
        depth_8_expr = "not not not not not not not A"
        try:
            validate_condition_syntax(depth_8_expr)
        except Exception as exc:
            self.fail(f"Depth 8 expression failed validation: {exc}")

    def test_ast_depth_boundary_depth_9_rejected(self) -> None:
        # Depth 9: 8 nots + A (1 + 8 = 9) -> must raise ValueError
        depth_9_expr = "not not not not not not not not A"
        with self.assertRaises(ValueError):
            validate_condition_syntax(depth_9_expr)

    def test_nested_parentheses_depth_8_accepted(self) -> None:
        # 8 nested parentheses: ((((((((A))))))))
        depth_8_parens = "((((((((A))))))))"
        validate_condition_syntax(depth_8_parens)

    def test_nested_parentheses_depth_9_rejected(self) -> None:
        # 9 nested parentheses: (((((((((A))))))))) -> must raise ValueError
        depth_9_parens = "(((((((((A)))))))))"
        with self.assertRaises(ValueError):
            validate_condition_syntax(depth_9_parens)

    def test_extreme_nesting_pre_validation_safety(self) -> None:
        # Verify that extreme nesting does not crash or raise uncaught RecursionError
        deep_parens = "(" * 50 + "A" + ")" * 50
        with self.assertRaises(ValueError):
            validate_condition_syntax(deep_parens)

        deep_nots = "not " * 50 + "A"
        with self.assertRaises(ValueError):
            validate_condition_syntax(deep_nots)


class ConditionEvaluationTests(unittest.TestCase):
    """Test propositional closed-world evaluation and short-circuit behavior."""

    def test_none_condition_always_true(self) -> None:
        self.assertTrue(evaluate_condition(None))
        self.assertTrue(evaluate_condition(None, frozenset()))
        self.assertTrue(evaluate_condition(None, frozenset({"vpn"})))

    def test_invalid_types_raise(self) -> None:
        with self.assertRaises(TypeError):
            evaluate_condition(123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            evaluate_condition("A", "not-a-set")  # type: ignore[arg-type]

    def test_closed_world_single_variable(self) -> None:
        self.assertTrue(evaluate_condition("vpn", frozenset({"vpn"})))
        self.assertFalse(evaluate_condition("vpn", frozenset()))
        self.assertFalse(evaluate_condition("vpn", frozenset({"other"})))

    def test_closed_world_conjunction(self) -> None:
        self.assertTrue(evaluate_condition("a and b", frozenset({"a", "b"})))
        self.assertFalse(evaluate_condition("a and b", frozenset({"a"})))
        self.assertFalse(evaluate_condition("a and b", frozenset({"b"})))
        self.assertFalse(evaluate_condition("a and b", frozenset()))

    def test_closed_world_disjunction(self) -> None:
        self.assertTrue(evaluate_condition("a or b", frozenset({"a"})))
        self.assertTrue(evaluate_condition("a or b", frozenset({"b"})))
        self.assertTrue(evaluate_condition("a or b", frozenset({"a", "b"})))
        self.assertFalse(evaluate_condition("a or b", frozenset()))

    def test_closed_world_negation(self) -> None:
        self.assertTrue(evaluate_condition("not a", frozenset()))
        self.assertFalse(evaluate_condition("not a", frozenset({"a"})))

    def test_complex_formula(self) -> None:
        expr = "(vpn or creds) and not waf_blocked"
        self.assertTrue(evaluate_condition(expr, frozenset({"vpn"})))
        self.assertTrue(evaluate_condition(expr, frozenset({"creds"})))
        self.assertFalse(evaluate_condition(expr, frozenset({"vpn", "waf_blocked"})))
        self.assertFalse(evaluate_condition(expr, frozenset()))

    def test_boolean_constants_evaluation(self) -> None:
        self.assertTrue(evaluate_condition("True", frozenset()))
        self.assertFalse(evaluate_condition("False", frozenset()))
        self.assertTrue(evaluate_condition("True and not False", frozenset()))
        self.assertTrue(evaluate_condition("False or True", frozenset()))

    def test_short_circuit_behavior(self) -> None:
        # False and ... halts on first False
        self.assertFalse(evaluate_condition("False and a", frozenset()))
        # True or ... halts on first True
        self.assertTrue(evaluate_condition("True or a", frozenset()))

    def test_set_or_frozenset_accepted(self) -> None:
        self.assertTrue(evaluate_condition("a", {"a"}))
        self.assertTrue(evaluate_condition("a", frozenset({"a"})))


if __name__ == "__main__":
    unittest.main()
