# Compiler-bound JavaScript and TypeScript dynamic-code observations

The actual pinned TypeScript compiler checks bounded closed JS/TS source
against the enrolled ES2022 declarations without resolving host modules or
emitting/running input. Compiler symbols establish whether a direct
invocation is the actual native eval or Function constructor, rather than
a similarly named shadowed submitted function.

The bounded straight-line data-flow classifies parameter-derived, literal
and unresolved values through compiler-bound const symbols, simple string
concatenation and template interpolation. It preserves actual call and
argument UTF-8 spans, compiler declaration identity, and every argument
origin. Parameters are potentially external origins, not a claim of an
attacker-controlled value. Branches, unknown calls, aliases and other
unresolved paths stay partial rather than producing a clean verdict.
Native compiler diagnostics are preserved separately.

The registered worker/reviewer adapter binds immutable source and
compiler/result digest; findings and partial observations never pass.
No-lint/no-findings not proof of code security. No submitted code is
executed, no general taint, injection or security guarantee. LANG-13 is
scoped partial for JavaScript and TypeScript only.
