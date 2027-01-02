# Scoped whole-system revision retest

`compareWholeSystemRetest` compares independently reviewed runtime
observations for a declared property across two distinct revisions.
It remains a runtime comparison, not a formal proof, production
qualification or deployment approval.

For project-scoped journals, the protected operator supplies:

- `before` and `after`: the submitted report references, project-scoped
  journal, independently enrolled capability registry, exact approved
  requirements, exact property manifest and durable cycle ID for each
  revision;
- an already-authenticated non-local principal with `runs:read` for
  the same tenant and project in both journals;
- a bounded set of `{testId, kind}` comparator selections. The profile
  callbacks and definitions must come from the two enrolled registries,
  not alternate caller-supplied profiles.

The property manifests explicitly identify their formal obligations
using `formalComponentIds`, including an empty array for properties
without a formal obligation. This is required even when a formal
receipt is unavailable.

The retest verifies the original ordered property identities,
assumptions and component links, and the complete enrolled test-to-
component mapping. Dispatch and comparison derive the same durable
cycle binding from the registered plan, its profile bindings, the
project scope, and the approved property and formal-component scope.
A submitted receipt must be the verified job recorded under that exact
cycle and test, not merely a valid job from the same revision. The
independent adapter then rechecks each retained observation before
comparing its findings. The operation performs no journal dispatch or
credit admission; the registered independent reviewer may replay its
approved isolated fixture.

A foreign scope or unauthorized principal is refused before any
receipt lookup. Missing, altered, remapped, cross-cycle or stale
evidence stays unresolved. Every declared component must have reviewed
runtime comparisons for its enrolled checks. A changed assumption or
formal-component list cannot reuse the previous cycle's identity.
The result explicitly marks `comparisonScope: REVIEWED_RUNTIME_ONLY`,
`formalEvidenceCompared: false`, `productionReady: false`,
and `deploymentAuthorized: false`. Formal model comparison is a
separate obligation.

The existing unscoped operator-only comparison accepts explicit
before/after profile bindings as before, and does not accept a
project principal.

Qualification (all local/disposable):

```sh
node --test backend/test/whole-system-workflow.test.js \
  backend/test/whole-system-property-recovery.test.js \
  backend/test/cross-service-recovery.test.js \
  backend/test/journal-coordinator.test.js
```

The scoped regression runs actual independently reviewed HTTP and
SQLite fixtures for faulty and corrected revisions, compares both
retained cycles, then demonstrates that a different fully verified
same-revision cycle cannot substitute its receipt. It exercises read-
only authorization, cross-tenant journals, alternate profile bindings,
omitted/relabelled tests, altered property assumptions, and mismatched
cycle/plan context. Journal dispatch counts remain unchanged by
comparison.
