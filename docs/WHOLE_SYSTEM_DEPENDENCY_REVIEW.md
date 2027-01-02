# Dependency-prioritized cross-component review

The protected whole-system supervisor may optionally supply
`dependencyReview` to `runWholeSystemAssurance`. It accepts only a
registered project-scoped registry and journal with a principal
authorized to read and submit that project. The ordinary canonical
plan and evidence checks are unchanged.

The operator enrollment contains:

- The exact project scope, and before/after scoped snapshots, each
  with the complete submission manifest entries and corresponding
  dependency-analysis inventory. The manifest is independently
  canonicalized and rehashed; every inventory path and digest must
  match it. The after revision must be the canonical candidate plan
  revision. The snapshots are operator analysis inputs, not a
  submitted-client assertion of what changed.
- Declared component root paths from the union of those inventories
  (removed roots can still trigger review).
- Declared component interfaces as `{consumer, provider}`, using
  the enrolled component identities. This may represent an agreed
  cross-language contract, such as an HTTP application reading a SQL
  data provider. It is not inferred proof of a runtime interface.

Reverse static dependencies are evaluated across both revisions.
A changed provider prioritizes its own enrolled runtime checks,
followed by directly or transitively affected consumers;
unmapped components and remaining registered checks are retained.
All canonical tests remain in the exact same traceability plan and
cycle; the priority is advisory and does not authorize evidence
reuse, new commands, enrollment changes, or skipping any test.
Partial static analysis stays explicitly partial. Unknown
dependencies cannot be inferred to be unaffected.

Qualification uses staged, exact source manifests for a JavaScript
HTTP/SQLite property. It verifies actual tenant-owner failure,
a corrected SQL insertion, prioritized SQLite review before the
JavaScript consumer with a one-test execution budget, full reviewed
property evidence after a second call, then a rollback in a fresh
durable cycle. Runtime checks have separate collector and reviewer
fixtures; no observation from the previous or repaired revision can
satisfy the rollback cycle. Cross-project snapshots, inconsistent
inventories/revisions and unknown interface identities are refused
before journal dispatch. SQL dependency analysis is still partial;
the interface is explicit operator enrollment, not fabricated parser
coverage. The separately pinned actual Z3 and signed evidence
regressions remain exercised by the same whole-system test suite.

```sh
node --test backend/test/whole-system-workflow.test.js \
  backend/test/whole-system-assurance.test.js \
  backend/test/submitted-dependency-impact.test.js
```

As before, reviewed declared checks are not universal software proof,
production qualification or permission to deploy.
