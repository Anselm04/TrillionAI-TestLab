# Native Java declared privacy flow

The pinned JDK21 compiler parses and attributes one bounded class with
static, non-overloaded String methods and no imports, annotation
processing, external source/class path or customer bytecode execution.
The actual compiler Trees and executable-element identity bind direct
local calls, new local String bindings, concatenation and the exact
declared sink arguments. Policy defines sensitive entry parameters and
authorized or unauthorized declared sink functions, without inferring
sensitivity from names. Source spans preserve native argument and
declaration positions. Mutation, branching, recursion, indirect calls
and external methods are refused. Sink bodies are declared boundaries,
not independently qualified external authorizations.

Signed independent role replay retains observed leaks as failed
findings and authorized/public observations as scoped successful
evidence. The existing hosted distinct OS-account harness exercises both.
No general Java information-flow proof, vulnerability-free claim,
customer execution or deployment is asserted.
