# Native Erlang source scope and Core compiler observations

The enrolled OTP compiler parses only a closed fixture module with explicit
exports and declared integer spec syntax, nonrecursive single-clause functions,
scalar variables, arithmetic and direct local calls. Actual scanner
annotations give physical source coordinates; native lint establishes variable
scope and reports unbound variables. The native compiler Core representation
independently confirms function names/arity and direct local call identities.
The trusted projection emits scope records without running a BEAM artifact.

Actual OTP 25 and 27 native positive/negative controls pass. Declared
integer spec syntax is not inferred type checking and LANG-05 remains
missing. Unregistered calls, parse transforms, external modules, recursion,
arbitrary runtime mechanisms and unsupported evidence fail closed. No
arbitrary execution, deployment or general semantics proof.
