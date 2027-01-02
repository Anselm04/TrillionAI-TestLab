# Native Ada closed compiler cross-reference intelligence

The enrolled GCC/GNAT frontend performs an actual semantic check (GNAT
check-only mode) of a closed submitted scalar procedure containing typed
nested functions, immutable initializers and direct calls. Its native ALI
xref section attributes procedure, function, parameter, local and root
value declarations, integer/long-integer native types, read/write
references and direct call events. Every retained declaration, reference
and call location is checked against the exact ASCII/UTF-8 source bytes;
compiler type errors retain actual source coordinates.

Closed grammar refuses external declarations, foreign dependencies,
pragmas, unknown calls, recursion and arbitrary execution mechanisms.
Temporary ALI metadata is discarded. No object is generated and submitted
source is not executed. The actual GNAT cross-reference is scope evidence
rather than proof of all Ada behavior, ownership or resource safety.
LANG-06 advances from missing to scoped partial for Ada and existing
types, dependency and reporting observations are broadened.
