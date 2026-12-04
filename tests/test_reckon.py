#!/usr/bin/env python3
"""Two-way proof for reckon: eval() executes arbitrary code from a calculator
string, while the AST-allowlist evaluator rejects anything non-arithmetic and
still computes real expressions."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("reckon", os.path.join(HERE, "..", "reckon.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: eval() runs arbitrary code (a harmless but arbitrary call).
    exploit = "__import__('os').getcwd()"
    result = m.evaluate_unsafe(exploit)
    check("the attack is real: eval() executed an arbitrary import/call", result == os.getcwd())

    # 2) The safe evaluator rejects the code-execution payload.
    try:
        m.evaluate_safe(exploit)
        check("safe evaluator rejects the __import__ payload", False, "no error")
    except m.UnsafeExpression:
        check("safe evaluator rejects the __import__ payload", True)

    # 3) It rejects any name/call/attribute/subscript.
    for bad in ["os.system('x')", "open('/etc/passwd')", "[].__class__", "a + 1", "lambda: 1", "().__class__"]:
        try:
            m.evaluate_safe(bad)
            check(f"safe evaluator rejects {bad!r}", False, "no error")
        except m.UnsafeExpression:
            check(f"safe evaluator rejects {bad!r}", True)

    # 4) It still computes real arithmetic correctly.
    check("safe evaluator computes precedence correctly", m.evaluate_safe("2 + 3 * 4") == 14)
    check("safe evaluator handles parentheses and unary minus", m.evaluate_safe("-(3 + 4) * 2") == -14)
    check("safe evaluator handles division and power", m.evaluate_safe("2 ** 10 / 4") == 256.0)
    check("safe evaluator handles modulo", m.evaluate_safe("17 % 5") == 2)

    print()
    print("=" * 46)
    print(f" reckon eval injection: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
