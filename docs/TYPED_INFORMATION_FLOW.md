# Native typed information-flow and fixed cross-language boundary

The closed JavaScript/TypeScript analyzer uses the pinned native
compiler's actual symbols, declared entry sensitive parameters and
explicit sink policy, with direct helper calls, local bindings and
byte-ranged provenance. CPython uses the actual AST and symbol table
to establish equivalent closed lexical/direct-call behavior. Unknown
calls, shadowing, branches, mutations, missing declarations and
unsupported expressions stay unresolved rather than becoming a
privacy pass. Neither analyzer calls submitted functions.

A fixed synthetic JavaScript sender actually serializes a local
JSON packet, and a native pinned CPython receiver consumes those
exact bytes. The sender's statically observed origin determines the
receiver's declared sensitive parameter; exact packet and delivered
value digests are preserved. Three actual controls cover unauthorized
sensitive output, authorized sensitive output and public output.
The independent native reviewer replays the registered fixed packet
fixture and signs exact evidence for the protected durable project;
revalidation refuses revoked evidence. No real sensitive source,
external endpoint, arbitrary program execution, or actual leak of
customer data is involved.

This is bounded LANG-13/16/25/46 evidence for the actual participating
language subsets, not full interprocedural program analysis or a
universal privacy/whole-system proof.
