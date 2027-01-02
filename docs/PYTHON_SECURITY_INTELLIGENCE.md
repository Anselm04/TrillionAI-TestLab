# Native CPython dynamic-code and shell intelligence

Actual pinned CPython compiler validation, AST and symbol table attribute
closed direct references to the enrolled standard-library subprocess and
os shell APIs, and builtin eval/exec. The submitted imports are parsed,
not executed. Import alias and actual lexical scope establish the standard
module name or builtin global candidate, not proof of the runtime provider;
shadowing, indirect aliases, unknown shell settings, branches and nested
scopes remain incomplete rather than proving safety.

Direct parameter/local string origin (including simple concatenation and
f-string interpolation) and exact UTF-8 call/input spans are recorded.
A literal vector with shell=False is not a shell finding in this bounded
profile, but is not a general command-safety proof. Native syntax/context
errors and source identity changes are rejected. The existing trusted
closed Python request validation is reused and its digest is reported.

No submitted code, dynamic expression, imported module or shell command
is executed. No general taint tracking, vulnerability absence, or
production qualification is claimed. LANG-13 advances to scoped partial
for Python only.
