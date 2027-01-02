# Project-scoped formal and runtime evidence

A signed formal observation for one project must not satisfy an
obligation in another project, even when the authenticated principal
has access to both, and both projects have the same source revision
and requirement label.

For project-scoped whole-system assurance, enroll the formal worker
and independent reviewer with the optional assurance context in their
registered scope:

```js
{
  runId, tenantId, solverSha256,
  assurance: { projectId, componentId, cycleSha256 }
}
```

Both Ed25519 roles sign the assurance context in addition to the
existing exact model, source revision, solver, run and tenant context.
The values are derived from protected operator enrollment. The
formal catalog's project must agree with the signed project, and the
strict component lookup checks the expected project, component,
requirement, source revision and cycle before reading the bundle.
The result has to reverify both signatures and match the submitted
evidence digest. A normal authorized formal catalog read is distinct
from permission to use a receipt to satisfy a whole-system obligation.

Derive the formal cycle identity from the approved registry plan and
its complete property scope (including explicitly enrolled formal
components and the test-to-component mapping) using
`wholeSystemScopeContextSha256` and `wholeSystemFormalCycleSha256` from
`backend/src/whole-system-cycle-scope.js`. The latter binds the exact
operator cycle ID, plan digest and property scope digest. It is the
same scope used for durable runtime admission. It is also recorded as
`propertyTrace.formalCycleSha256` in a scoped run report for operator
enrollment and review. It is an identifier, not authorization.

A scoped read-only assessment combining stored reviewed Python
runtime evidence and formal evidence additionally requires the
original enrolled journal and cycle ID. The referenced runtime
observation must be the verified, integrity-checked job recorded
under that exact plan cycle **and** independently verify against the
private controller bundle. A valid receipt from another cycle or
project cannot complete a property. Formal-only legacy receipts can
still be inspected through their original operator workflow, but
they cannot be retrofitted or used to satisfy a scoped property
obligation.

The verified result still means only that the declared checks have
been reviewed. Formal evidence is bounded by the enrolled model and
implementation transition witness scope; runtime checks are bounded
by the registered fixtures. No universal proof, production readiness,
deployment authorization, or provider integration is asserted.

Focused local regression:

```sh
node --test backend/test/formal-results-catalog.test.js \
  backend/test/python-project-runtime.test.js \
  backend/test/whole-system-workflow.test.js
```

The non-gated tests sign real scope-bound Ed25519 receipts for
synthetic finite reports, check catalog relabeling and legacy retrofit
rejection, and combine a protected recovered Python report with its
exact durable cycle without another guest execution. The
implementation-linked HTTP/SQLite fixture additionally uses the
pinned actual Z3 solver selected by `TESTLAB_Z3_LIBRARY`,
`TESTLAB_Z3_SHA256` and `TESTLAB_Z3_VERSION`, with independent formal
roles and actual SQLite transition witnesses. It demonstrates failed
closed property assessment for authentic but wrong-project,
wrong-component, legacy and other-cycle receipts; and completion
of declared checks for the correctly bound receipt without repeating
runtime execution.
