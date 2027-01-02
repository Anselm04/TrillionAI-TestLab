# Native F# closed submitted semantics

The enrolled .NET 8.0.408 FSharp Compiler Service and pinned reference
assembly inventory perform ParseAndCheckProject on ordered, bounded closed
submitted scalar F# files. Actual compiler symbol uses attribute function
signatures, value/parameter/local inferred types and exact source and
declaration ranges. Explicitly submitted module-to-module function
references yield cross-file dependency edges; a reference is not a proof
of a runtime call or execution. Native wrong-type and source-order errors
are retained separately.

The trusted FSI helper is run, not the submitted code. External symbols
beyond the narrow approved FSharp.Core scalar and arithmetic operations
are unsupported, with no package resolution or source generation. Physical
source ranges are ASCII/UTF-8 scoped. LANG-06 advances from missing to
partial for F#; scoped types, dependencies and reporting are broadened
without claiming other completed cells.
