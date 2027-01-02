# Native Julia syntax and typed IR intelligence

The enrolled Julia 1.11.7 compiler inspects a bounded, closed set of
nonrecursive integer function definitions. Actual JuliaSyntax leaf ranges
identify each declaration and reference in the submitted source. Native
unoptimized typed IR confirms local-slot identities and types, direct
local call identities, return types and arithmetic operation counts.
Actual unresolved global IR observations are reported separately from
admission denial; no false compiler-rejection claim is made.

The trusted helper creates only admitted function definitions in a
disposable module for native inference; none of their bodies are invoked.
The launcher, Julia runtime and system image are pinned. External imports,
macros, foreign mechanisms and unknown calls are refused. No external
package resolution, arbitrary customer execution or general type proof.
