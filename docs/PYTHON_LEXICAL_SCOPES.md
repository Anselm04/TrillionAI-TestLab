# Python lexical scope evidence

The offline worker `backend/tools/python-lexical-scopes.py` uses the symbol-table pass from CPython 3.12.8. It accepts a version 1 JSON request on standard input with `path`, `sourceBase64`, `sourceSha256` and `revisionSha256`. The worker parses the submitted bytes as UTF-8 source and reports lexically classified symbols by scope. Scope IDs are local to the report, with parent IDs for nested scopes.

A classification covers compiler flags for parameters, imports, references, assignments, local names, globals, nonlocals and free variables. Flags can overlap. The result includes source, revision and analyzer digests. Cross-file member binding, individual read-to-definition edges and runtime dispatch require separate analysis.

Run the worker only in an approved analysis environment. The process protocol verifies the interpreter version. The worker has independent source, scope, symbol and output limits and clears scopes on truncation.

Job `python-ast-parser` in run [48946041420](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48946041420) executed `backend/test/python_lexical_scopes_test.py` with 3 tests and zero failures on CPython 3.12.8. That job checked out `c348419ccfd91930f580daa5f272af3bde2a9254`, which does not change the worker. The worker behavior is `16231095bbaeb63344ff1f58f07332a0bbb63b75`. This is not a QEMU guest, not read-to-definition binding, and not catalog semantic analysis. LANG-06 stays open.

`backend/tools/python-same-scope-loads.py` is a separate worker. It can bind a parameter that the function does not assign, and it leaves every local assignment as `REACHING_DEFINITION_NOT_DECIDED`. Free, global and nonlocal names stay `OUTSIDE_SCOPE_UNRESOLVED`. A lambda or comprehension makes the file `UNMODELED_SCOPE`. It does not execute source. It is not catalog semantic analysis. It is not fixture-qualified until a CPython 3.12.8 job is recorded.
