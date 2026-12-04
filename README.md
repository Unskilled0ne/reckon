# reckon

**Arithmetic evaluated by an AST allowlist, not `eval()` — eval injection proven blocked both ways in CI.**

A "calculator" endpoint that does `eval(expr)` on user input is **remote code
execution**: `__import__('os').system('…')` runs with your process's privileges.
Even `ast.literal_eval` only handles literals, not arithmetic. `reckon` parses the
expression and walks the AST, allowing **only** numeric literals and arithmetic
operators — no names, calls, attributes or subscripts — and proves both
directions on every push against the real `ast` module.

```
evaluate_unsafe("__import__('os').getcwd()")   ─► runs it, returns the real cwd   → RCE (the risk)
evaluate_safe(  "__import__('os').getcwd()")    ─► UnsafeExpression                 → BLOCKED
evaluate_safe(  "os.system('x')" / "lambda: 1") ─► UnsafeExpression                 → BLOCKED
evaluate_safe(  "2 + 3 * 4")                     ─► 14                                → OK
evaluate_safe(  "-(3 + 4) * 2")                  ─► -14                               → OK
```

## How it works

[`reckon.py`](reckon.py):

- **`evaluate_safe(expr)`** — `ast.parse(expr, mode="eval")`, then a recursive
  walk that accepts only `Expression`, numeric `Constant`, `BinOp`/`UnaryOp` with
  arithmetic operators. Any other node type (`Name`, `Call`, `Attribute`,
  `Subscript`, `Lambda`, …) raises `UnsafeExpression`, so no identifier or call
  is ever reachable. Booleans and non-numeric constants are rejected too.
- **`evaluate_unsafe`** — `eval(expr)`, included only to demonstrate the RCE.

## Run it

Requires Docker.

```bash
bash tests/run_eval.sh
```

Expected tail:

```
 reckon eval injection: 12 passed, 0 failed
```

## Layout

```
reckon.py            evaluate_safe (AST allowlist walk) + evaluate_unsafe (the demo)
tests/test_reckon.py the two-way proof (eval runs __import__, then rejected; names/calls/lambdas rejected; arithmetic works)
tests/run_eval.sh    runs it in a pinned Python image against real ast
.github/workflows/   CI: the eval-injection proof + shellcheck
```

## Limits (what this does and does not prove)

- **Allowlist node types; never blocklist strings.** Filtering for `__import__`
  or `os` in the text is bypassable (`getattr`, dunder chains, encodings). Walking
  the parsed AST and permitting only arithmetic nodes is what makes this sound.
- **Bound the maths, too.** `2 ** 999999999` is a CPU/memory DoS even with no code
  execution; cap operand/exponent size (or the evaluation cost) for untrusted
  input, and pair with a request timeout.
- **This is arithmetic, not a language.** If users need variables or functions,
  use a purpose-built sandboxed expression library with an explicit environment —
  don't widen this allowlist toward `eval`.
- **`evaluate_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
