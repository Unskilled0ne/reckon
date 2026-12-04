#!/usr/bin/env python3
"""reckon - evaluate arithmetic with an AST allowlist, never eval() (CWE-95).

A "calculator" endpoint that does ``eval(expr)`` on user input is remote code
execution: ``__import__('os').system('rm -rf ...')`` runs with your process's
privileges. Even ``ast.literal_eval`` is only for literals, not arithmetic. The
fix is to parse the expression and walk the AST, allowing *only* numeric literals
and arithmetic operators - no names, calls, attributes or subscripts.

  * evaluate_safe(expr)     - the numeric result, or ValueError if the expression
        uses anything outside the arithmetic allowlist. Use this.
  * evaluate_unsafe(expr)   - eval(); included ONLY to demonstrate the RCE in tests.
"""
from __future__ import annotations

import ast
import operator

_BIN = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod, ast.Pow: operator.pow,
}
_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}


class UnsafeExpression(ValueError):
    """Raised when an expression uses anything outside the arithmetic allowlist."""


def evaluate_unsafe(expr: str):
    """DO NOT USE. eval() on user input is arbitrary code execution."""
    return eval(expr)  # noqa: S307 - intentionally the vulnerable path, for the demo


def _eval_node(node):
    if isinstance(node, ast.Expression):
        return _eval_node(node.body)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
            raise UnsafeExpression(f"non-numeric constant: {node.value!r}")
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN:
        return _BIN[type(node.op)](_eval_node(node.left), _eval_node(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
        return _UNARY[type(node.op)](_eval_node(node.operand))
    raise UnsafeExpression(f"disallowed syntax: {type(node).__name__}")


def evaluate_safe(expr: str):
    """Evaluate a pure arithmetic expression; reject anything else."""
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise UnsafeExpression(f"syntax error: {exc}") from exc
    return _eval_node(tree)


if __name__ == "__main__":
    print(evaluate_safe("2 + 3 * 4"))
    try:
        evaluate_safe("__import__('os').getcwd()")
    except UnsafeExpression as exc:
        print("rejected:", exc)
