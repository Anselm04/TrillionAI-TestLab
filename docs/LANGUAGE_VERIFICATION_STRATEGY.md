# Registered goal-specific verification strategy (LANG-44)

Select a deterministic strategy for a named registered language, requested
immutable revision and one of eight verification goals: syntax, semantic,
execution, formal, security, whole-system, differential or numerical.
The selection reads actual per-language requirement cells and their scoped
source evidence; it does not infer a capability from a generic language
family or from the presence of a compiler.

Every stage distinguishes registered historical fixture evidence,
unqualified candidate work, an actual uncovered requirement and an
external blocker. Each candidate requires fresh exact-revision
verification. A missing/unassessed stage remains an engineering gap.
Strategy outputs are digest-bound, contain only enrolled profile IDs
and implementation references, and cannot authorize arbitrary commands,
tool installation, customer execution, proof-cache reuse or deployment.

Tests exercise every registered language against all eight goals, compare
actual C# Roslyn type-binder and WebAssembly runtime selections against
uncovered hardware semantics and formal gaps, and reject arbitrary
command, invalid revision and unknown language/goal inputs. LANG-44 gains
partial shared implementation evidence for all 47 tested language IDs,
not general automatic testing or independent host qualification.

Run:

```sh
cd backend
node --test test/language-verification-strategy.test.js
```

Future work must integrate this advisory strategy with trusted coordinator
admission and actual scoped tool dispatch/review. Historical observations
are never treated as current-revision qualification.

## Read-only authenticated API

`POST /languages/verification-strategy` accepts exactly
`{"languageId":"csharp","goal":"SEMANTIC","revisionSha256":"<64 lowercase hex>"}`
as bounded JSON. The normal API authentication and `runs:read` grant
are required. It returns the advisory, digest-bound strategy; it neither
runs a tool nor reserves/charges usage. Arbitrary command fields and
unknown language/goal/revision are rejected. The supplied digest identifies
the requested strategy scope, not an assertion that the source itself has
been stored or reviewed.

The real loopback Identity/API fixture covers valid requests, forged/weak
authentication, unsupported language and caller command refusal. Existing
submission, tenant isolation, and execution tests remain unchanged.

The dashboard also reads the authenticated, scoped
`GET /languages/{languageId}/requirements` route. This returns the
selected registered language's exact 50-cell requirement trace and
status counts with `customerRunStatus: NOT_EXECUTED` and
`productionReady: false`. It requires `runs:read` and does not
accept a project path, customer source, execution configuration or
write operation. Unknown language IDs are refused. The client
reconstructs counts from the returned cells before showing coverage.
