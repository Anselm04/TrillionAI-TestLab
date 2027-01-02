# Closed CPython coroutine intelligence

The pinned CPython 3.12.8 worker compiles submitted AST in memory without
executing it and uses the native symbol table to verify closed direct call
bindings. It records exact UTF-8 byte ranges, argument count mismatches,
awaited calls, discarded coroutines, and directly returned but unawaited
coroutines. Unlike JavaScript promise forwarding, returning a Python
coroutine from an async function does not await it. A trusted test-authored
fixed runtime counterexample establishes the distinction.

Immediately following same-function single-use local storage is observed
as awaited; conditional or intervening consumption, reassignments, unknown
awaits, unmodeled calls, async generators and shadowed declarations are
partial or unsupported. No arbitrary modules or source execution, general
alias/control-flow proof, runtime scheduling or race-freedom claim.
The pinned worker rejects unregistered interpreter versions and altered
source identity. Source and output budgets are enforced. LANG-11 advances
only to scoped partial for Python.
