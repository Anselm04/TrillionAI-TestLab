# Whole-system review of stored runtime evidence

`assessWholeSystemReviewedRuntime` is an operator-side, read-only assessment
of a declared property manifest and already collected runtime observations.
It does not start a test job, award credits, certify a product or authorize
deployment.

The protected Python project controller observes a different receipt
identity from the legacy reviewed Node controller. For Python the evidence
ID is the SHA-256 digest of the complete independently reviewed report,
while its run ID is the durable execution UUID. A component's
`runtimeEvidence` reference must link the registered test ID to that exact
evidence digest (or the component's existing single evidence digest may be
used). The controller verifies the exact private stored bundle against
both signed role envelopes, including their immutable profile, source
revision, project and meter context. A submitted copy of the signatures
without the matching private bundle cannot satisfy a requirement.

For a project-scoped runtime, the caller supplies the enrolled capability
registry, its exact requirement list and the already-authenticated
principal with `runs:read` for that tenant and project. An alternate
plan or binding cannot override the registry. A foreign or local
principal, mismatched registry/runtime scope, or a different formal
catalog principal is refused before evidence resolution. A read-only
review does not require `runs:submit`. The unscoped legacy Node operator
interface retains its explicit plan and bindings.

The report distinguishes a passing registered test from complete
property evidence. Every linked component needs passing reviewed runtime
evidence, and every registered formal obligation needs reviewed model
evidence. A missing component, missing evidence or failed verification
remains unresolved; a reproduced runtime failure or formal
counterexample is a reviewed finding. Even when every declared check is
reviewed, the property and whole-system assurance remain `NOT_ASSURED`,
and `productionReady` and execution claims remain false.

Focused qualification:

```sh
node --test backend/test/python-project-runtime.test.js \
  backend/test/whole-system-assurance.test.js \
  backend/test/whole-system-workflow.test.js \
  backend/test/whole-system-property-recovery.test.js \
  backend/test/requirement-traceability.test.js
```

The Python fixture creates two independent Ed25519 role receipts with
the registered test oracle and bounded synthetic guest runner, persists
the protected controller bundle, recovers it from recorded receipts, and
then checks read-only assessment, exact digests, missing component and
revision mismatch, unauthorized scope, altered signed receipt and altered
protected bundle. Those review checks do not initiate another guest
execution. Physical host custody and production provider acceptance still
require their separate approved qualification.
