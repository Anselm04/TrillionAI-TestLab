# Native PowerShell compiler static scope and type observations

The enrolled PowerShell parser and compiler VariableAnalysis API examine
a closed submitted script containing typed integer function parameters,
one optional typed local assignment and direct named call candidates,
and simple arithmetic return expressions. Actual native per-function
tuple slots identify distinct bindings and references, including variables
with the same name in separate scopes. Native AST type inference with
RuntimePermissions.None confirms integer expression/reference types;
static parameter/local constraints come from compiler AST attributes.

The trusted helper does not execute the supplied script or permit runtime
evaluation. Native parser errors and unresolved scope slots are retained;
foreign commands, dynamic expressions and unsupported forms fail closed.
Static named calls are admitted candidate matches, not dynamic command
resolution guarantees. Native compiler and runtime artifacts are pinned.
No general type or production readiness claim.
