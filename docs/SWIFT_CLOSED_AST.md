# Closed Swift native type and binding observations

The bounded Swift profile accepts single-file, closed scalar functions with
typed parameters, local bindings, arithmetic and previously declared direct
calls. Imports, recursive calls, unsupported constructs and external entry
points fail closed. It does not execute the source.

The pinned native Swift compiler and frontend run typecheck and AST dump
only, using a private module cache. Native declaration locations resolve
parameter/local identities and direct function references, including identical
parameter names in different functions. Native types and operators and exact
source byte ranges are retained. Duplicate compiler AST representations are
deduplicated. Actual compiler rejections are distinguished from unavailable
or incomplete observations.

Local qualification used Swift 6.2.3 and official signed Swift 6.4.3, including type and unresolved-name
rejections, admission controls and deterministic independent repeated
observations. The integrated suite passed 1,440 tests, 78 gated, zero failed.
This supports scoped partial LANG-05, LANG-06 and LANG-21 evidence only;
not general Swift semantic completeness, execution or production acceptance.

The hosted Ubuntu image 20261129.29 supplied Swift 6.4.3 outside the
initial version admission. Its official signed release was independently
verified and passed the same three actual AST and negative-control tests;
only that exact additional release is admitted. CI prints the actual version.
