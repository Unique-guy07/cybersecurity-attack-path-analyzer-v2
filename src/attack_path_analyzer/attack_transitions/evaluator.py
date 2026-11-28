"""Fail-closed 3-valued propositional condition evaluator for Milestone 12.

Implements M12.3:
- Three-valued Kleene propositional logic over (True, False, Unknown / None):
    * not None -> None
    * True and None -> None, False and None -> False
    * True or None -> True, False or None -> None
- Open-World Baseline Evaluation (Stage B):
    * Missing defensive variables evaluate to None -> EVALUATION_INCOMPLETE.
- Explicit Scenario Evaluation (Stage C):
    * Validates scenario context against empirical facts, raising EvaluationConflictError on contradiction.
    * Returns CONDITIONS_SATISFIED, CONDITIONS_NOT_SATISFIED, or EVALUATION_INCOMPLETE.
- Preserves VerificationStatus strictly (does not alter UNVERIFIED).
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from ..conditions import validate_condition_syntax
from ..security_models import (
    AttackTransition,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from .condition_builder import (
    EvaluationConflictError,
    check_scenario_conflicts,
)


def evaluate_3valued_ast(
    condition: str | None,
    context: Mapping[str, Any] | None = None,
    *,
    closed_world: bool = False,
) -> bool | None:
    """Evaluate a propositional condition under 3-valued Kleene logic.

    Returns:
        True if satisfied, False if refuted, or None if evaluation is incomplete / unknown.
    """
    if condition is None:
        return True

    validate_condition_syntax(condition)
    tree = ast.parse(condition, mode="eval")
    ctx = context or {}

    def _eval_node(node: ast.AST) -> bool | None:
        if isinstance(node, ast.Expression):
            return _eval_node(node.body)

        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return node.value
            raise ValueError(f"Unsupported constant in condition: {node.value!r}")

        if isinstance(node, ast.Name):
            var_name = node.id
            if var_name in ctx:
                val = ctx[var_name]
                if isinstance(val, bool):
                    return val
                if val is None:
                    return None
                return bool(val)
            # Not in context
            if closed_world:
                return False
            return None

        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.Not):
                op_val = _eval_node(node.operand)
                if op_val is None:
                    return None
                return not op_val
            raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")

        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                has_unknown = False
                for child in node.values:
                    child_val = _eval_node(child)
                    if child_val is False:
                        return False
                    if child_val is None:
                        has_unknown = True
                return None if has_unknown else True

            if isinstance(node.op, ast.Or):
                has_unknown = False
                for child in node.values:
                    child_val = _eval_node(child)
                    if child_val is True:
                        return True
                    if child_val is None:
                        has_unknown = True
                return None if has_unknown else False

            raise ValueError(f"Unsupported boolean operator: {type(node.op).__name__}")

        raise ValueError(f"Unexpected AST node: {type(node).__name__}")

    return _eval_node(tree)


def evaluate_transition_condition(
    transition: AttackTransition,
    context: Mapping[str, Any] | None = None,
    *,
    closed_world: bool = False,
    empirical_facts: Mapping[str, Any] | None = None,
) -> TransitionEvaluationStatus:
    """Evaluate an AttackTransition's condition against a context.

    Raises:
        EvaluationConflictError: If context contradicts empirical facts.
    """
    if context and empirical_facts:
        check_scenario_conflicts(context, empirical_facts)

    result = evaluate_3valued_ast(
        transition.condition,
        context=context,
        closed_world=closed_world,
    )
    if result is True:
        return TransitionEvaluationStatus.CONDITIONS_SATISFIED
    elif result is False:
        return TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED
    else:
        return TransitionEvaluationStatus.EVALUATION_INCOMPLETE


def evaluate_transition(
    transition: AttackTransition,
    context: Mapping[str, Any] | None = None,
    *,
    closed_world: bool = False,
    empirical_facts: Mapping[str, Any] | None = None,
) -> AttackTransition:
    """Evaluate and return a copy of AttackTransition with updated evaluation_status.

    VerificationStatus remains completely unchanged.
    """
    new_status = evaluate_transition_condition(
        transition,
        context=context,
        closed_world=closed_world,
        empirical_facts=empirical_facts,
    )
    return replace(
        transition,
        evaluation_status=new_status,
        # verification_status remains unchanged!
    )
