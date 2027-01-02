# Submitted closed C/C++ privacy flow

The native C11/C++17 Clang syntax-only adapter accepts a bounded, closed
scalar subset of submitted source. A declared entry identifies sensitive
parameters; declared empty sink functions identify authorized or public
destinations. Compiler declaration identities and byte ranges bind
parameters, immutable local declarations, direct nonrecursive helpers,
integer expressions and actual sink argument positions. Sensitivity is
conservatively propagated through these expressions. A sensitive argument
to an unauthorized declared sink is an observed leak, not a passing result.

The source grammar excludes directives, comments, external declarations,
indirect calls, branches, loops, mutation, memory aliasing and complex
native constructs. Policy, source, revision and pinned compiler identity
are incorporated in signed independent replay. An authorized scoped
report can participate in a static whole-system trace; a leak or unsupported
source cannot be promoted to a passing trace. The analyzer never compiles
a binary, links or executes submitted source. It does not establish
the complete semantics of arbitrary C/C++ or external sinks, numerical
correctness, general information-flow security, or production qualification.
