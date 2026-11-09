"""Safe AST-based Boolean propositional logic parser and evaluator.

This module provides validation and closed-world evaluation for transition
conditions modeled on directed graph edges. It restricts expressions to
pure propositional logic over string identifiers and boolean literals,
enforcing strict length and depth bounds with no dynamic code execution.
"""

from __future__ import annotations

import ast
import keyword
import re

_MAX_CONDITION_LENGTH = 256
_MAX_IDENTIFIER_LENGTH = 64
_MAX_AST_DEPTH = 8

_IDENTIFIER_REGEX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_PYTHON_KEYWORDS = frozenset(keyword.kwlist) - {"True", "False"}


def _validate_node(node: ast.AST) -> int:
    """Recursively validate AST whitelist and compute tree depth.

    Depth definition:
        depth(Expression(E)) = depth(E)
        depth(Name) = 1
        depth(Constant(bool)) = 1
        depth(UnaryOp(Not, operand)) = 1 + depth(operand)
        depth(BoolOp(And/Or, values)) = 1 + max(depth(v) for v in values)

    Returns:
        The integer depth of the subtree rooted at `node`.

    Raises:
        ValueError: If node type is disallowed, identifiers/constants are invalid,
                    or depth exceeds _MAX_AST_DEPTH.
    """
    if isinstance(node, ast.Expression):
        return _validate_node(node.body)

    if isinstance(node, ast.Constant):
        if not isinstance(node.value, bool):
            raise ValueError(
                f"Unsupported constant {node.value!r}. Only boolean literals "
                "True and False are permitted in conditions."
            )
        return 1

    if isinstance(node, ast.Name):
        ident = node.id
        if not _IDENTIFIER_REGEX.match(ident):
            raise ValueError(f"Invalid condition identifier: '{ident}'")
        if len(ident) > _MAX_IDENTIFIER_LENGTH:
            raise ValueError(
                f"Identifier '{ident}' exceeds maximum length of {_MAX_IDENTIFIER_LENGTH} characters"
            )
        if ident in _FORBIDDEN_PYTHON_KEYWORDS:
            raise ValueError(f"Identifier '{ident}' is a reserved Python keyword")
        return 1

    if isinstance(node, ast.UnaryOp):
        if not isinstance(node.op, ast.Not):
            raise ValueError(
                f"Unsupported unary operator: {type(node.op).__name__}. Only 'not' is permitted."
            )
        operand_depth = _validate_node(node.operand)
        depth = 1 + operand_depth
        if depth > _MAX_AST_DEPTH:
            raise ValueError(
                f"Condition expression exceeds maximum nesting depth of {_MAX_AST_DEPTH} (actual: {depth})"
            )
        return depth

    if isinstance(node, ast.BoolOp):
        if not isinstance(node.op, (ast.And, ast.Or)):
            raise ValueError(
                f"Unsupported boolean operator: {type(node.op).__name__}. Only 'and' and 'or' are permitted."
            )
        if not node.values:
            raise ValueError("Empty boolean operation")
        child_depths = [_validate_node(v) for v in node.values]
        depth = 1 + max(child_depths)
        if depth > _MAX_AST_DEPTH:
            raise ValueError(
                f"Condition expression exceeds maximum nesting depth of {_MAX_AST_DEPTH} (actual: {depth})"
            )
        return depth

    raise ValueError(
        f"Disallowed AST construct: {type(node).__name__}. Only boolean logic "
        "expressions (and, or, not, identifiers, True, False) are permitted."
    )


def validate_condition_syntax(condition_str: str) -> None:
    """Validate that condition_str is a well-formed propositional formula within resource limits.

    Raises:
        TypeError: If condition_str is not a string.
        ValueError: If condition_str is empty/whitespace, exceeds 256 characters,
                    exceeds nesting depth of 8, contains syntax errors, or uses
                    unwhitelisted AST constructs.
    """
    if not isinstance(condition_str, str):
        raise TypeError(f"Condition must be a string, got {type(condition_str).__name__}")

    if len(condition_str) > _MAX_CONDITION_LENGTH:
        raise ValueError(
            f"Condition expression exceeds maximum length of {_MAX_CONDITION_LENGTH} characters "
            f"(actual: {len(condition_str)})"
        )

    if not condition_str.strip():
        raise ValueError("Condition expression cannot be empty or whitespace-only")

    # Safe iterative pre-validation of parenthesis nesting to prevent parser recursion
    paren_depth = 0
    for char in condition_str:
        if char == "(":
            paren_depth += 1
            if paren_depth > _MAX_AST_DEPTH:
                raise ValueError(
                    f"Condition expression exceeds maximum nesting depth of {_MAX_AST_DEPTH}"
                )
        elif char == ")":
            paren_depth -= 1
            if paren_depth < 0:
                raise ValueError("Unmatched closing parenthesis in condition")
    if paren_depth != 0:
        raise ValueError("Unmatched opening parenthesis in condition")

    # Safe iterative pre-validation of consecutive unary 'not' operators
    tokens = condition_str.split()
    consecutive_not = 0
    for token in tokens:
        cleaned = token.strip("()")
        if cleaned == "not":
            consecutive_not += 1
            if consecutive_not > _MAX_AST_DEPTH:
                raise ValueError(
                    f"Condition expression exceeds maximum nesting depth of {_MAX_AST_DEPTH}"
                )
        else:
            consecutive_not = 0

    try:
        tree = ast.parse(condition_str, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid condition syntax: {exc}") from exc

    _validate_node(tree)


def get_condition_identifiers(condition: str | None) -> frozenset[str]:
    """Extract all propositional variable identifiers from a condition expression.

    Parameters:
        condition: Propositional expression string, or None for unconditional passability.

    Returns:
        Frozenset of variable identifier strings referenced in the condition.

    Raises:
        TypeError: If condition is not str or None.
        ValueError: If condition syntax or AST is invalid.
    """
    if condition is None:
        return frozenset()

    if not isinstance(condition, str):
        raise TypeError(f"Condition must be a string or None, got {type(condition).__name__}")

    validate_condition_syntax(condition)
    tree = ast.parse(condition, mode="eval")
    return frozenset(
        node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
    )


def evaluate_condition(
    condition: str | None, context: frozenset[str] | set[str] | None = None
) -> bool:
    """Evaluate a propositional condition against an active context under closed-world assumptions.

    Parameters:
        condition: Propositional expression string, or None for unconditional passability.
        context: Set or frozenset of active condition identifier strings. Defaults to empty set.

    Returns:
        True if the condition is satisfied (or None), False otherwise.

    Raises:
        TypeError: If condition is not str/None, or context is not frozenset/set/None.
        ValueError: If condition syntax or AST is invalid.
    """
    if condition is None:
        return True

    if not isinstance(condition, str):
        raise TypeError(f"Condition must be a string or None, got {type(condition).__name__}")

    if context is None:
        active_context: frozenset[str] = frozenset()
    elif isinstance(context, (frozenset, set)):
        active_context = frozenset(context)
    else:
        raise TypeError(f"Context must be a frozenset, set, or None, got {type(context).__name__}")

    validate_condition_syntax(condition)
    tree = ast.parse(condition, mode="eval")

    def _eval_node(node: ast.AST) -> bool:
        if isinstance(node, ast.Expression):
            return _eval_node(node.body)
        if isinstance(node, ast.Constant):
            return bool(node.value)
        if isinstance(node, ast.Name):
            return node.id in active_context
        if isinstance(node, ast.UnaryOp):
            return not _eval_node(node.operand)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                for val in node.values:
                    if not _eval_node(val):
                        return False
                return True
            elif isinstance(node.op, ast.Or):
                for val in node.values:
                    if _eval_node(val):
                        return True
                return False
        raise ValueError(f"Unexpected AST node during evaluation: {type(node).__name__}")

    return _eval_node(tree)


__all__ = [
    "evaluate_condition",
    "get_condition_identifiers",
    "validate_condition_syntax",
]
