# Python lexical scope evidence

The offline worker `backend/tools/python-lexical-scopes.py` uses the symbol-table pass from CPython 3.12.8. It accepts a version 1 JSON request on standard input with `path`, `sourceBase64`, `sourceSha256` and `revisionSha256`. The worker parses the submitted bytes as UTF-8 source and reports lexically classified symbols by scope. Scope IDs are local to the report, with parent IDs for nested scopes.

A classification covers compiler flags for parameters, imports, references, assignments, local names, globals, nonlocals and free variables. Flags can overlap. The result includes source, revision and analyzer digests. Cross-file member binding, individual read-to-definition edges and runtime dispatch require separate analysis.

Run the worker only in an approved analysis environment. The process protocol verifies the interpreter version. The worker has independent source, scope, symbol and output limits and clears scopes on truncation.
