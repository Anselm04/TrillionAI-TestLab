# Native GHC renamer and typechecker scope intelligence

The enrolled GHC compiler uses no-code renamer and typechecker diagnostics
on a closed module of nonrecursive integer functions and scalar local
bindings. Actual renamer stamped names bind parameters, local declarations,
signature names and references, including same-named parameters in separate
functions. Native typechecker signatures establish closed integer function
types. Native ranges and references are checked against every admitted
source token, and volatile compiler name stamps are not retained.

The compiler, settings and installed package database are fingerprinted.
Only the base package is available to the admitted configuration. Native
incompatible scalar diagnostics are separated from admission refusals.
Both actual GHC 9.4.7 and 9.6.6 pass the native controls. No arbitrary
imports, recursion, Template Haskell, code generation, execution or
general language-wide proof is authorized.
