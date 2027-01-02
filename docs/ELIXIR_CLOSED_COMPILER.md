# Native Elixir parser and backend scope intelligence

The enrolled Elixir native parser builds a quoted AST with physical token
positions. A bounded closed module admits only explicit integer spec
syntax, nonrecursive integer functions, variables, arithmetic, and direct
local calls. Compilation of this admitted module in a disposable VM
produces backend abstract code, confirming per-function variable stamps,
declarations, references and local calls. No admitted function is invoked.

Elixir 1.18 retains backend native columns; legacy 1.14 provides backend
line positions only. Exact columns in both cases come from the native
quoted parser, and backend observations are matched only when unique.
The observation is fail-closed for ambiguous or inconsistent locations,
unknown imports, custom macros, external calls, and undefined variables.
Actual native 1.14/OTP25 and 1.18/OTP27 controls passed. Declared
spec syntax is not inferred type checking; LANG-05 remains missing.
No arbitrary customer execution, deployment or general semantic proof.
