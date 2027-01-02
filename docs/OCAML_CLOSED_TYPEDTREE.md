# Native OCaml declaration and binding intelligence

The enrolled native OCaml compiler processes a bounded closed submitted
source using typedtree and inferred-interface modes only. Nonrecursive
integer functions, explicitly annotated scalar parameters, local
bindings and direct calls are admitted. Native stamped identifier
observations bind each declaration and reference to its exact physical
source range, including same-named parameters in separate functions.
Native inferred top-level integer function signatures and built-in
arithmetic operator references are independently observed. Unstable
stamp numbers are not retained.

Native type-error diagnostics retain the compiler source positions.
Unknown identifiers, foreign modules, recursion, dynamic mechanisms and
unsupported forms fail closed. The compiler and standard-library
interface are fingerprinted; no artifact is run, and no general type
inference guarantee, arbitrary source execution or production proof is
claimed. Actual native OCaml 4.14.1 and 5.3.0 positive, negative and
trace controls pass.
