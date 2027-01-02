# Revision-scoped formal proof dependency invalidation (FV-04, FV-06)

The trusted source-link coordinator now binds an explicitly reviewed proof's
dependency roots to actual submitted static dependency analysis for the
exact model/source revision. The manifest is immutable and digest-bound to
the canonical analysis and root set. This does not establish complete proof
assumptions or authorize unrestricted reuse.

Passing actual before/after source inventories through the existing
cross-language dependency impact engine derives the changed, removed and
transitively affected source paths. The protected source-link store
transactionally retires old-revision links and prioritizes affected
models, separates unaffected roots requiring re-linking, and reports
unresolved/legacy/partial manifests conservatively. All old-revision
evidence is invalidated rather than carried across source revisions; an
unaffected root is a re-link candidate, not automatic proof reuse.
A persistent source retirement fence refuses delayed re-registration
even with a new model ID. Tenant, source kind and record identity are
scoped; a delayed old-revision event cannot retire the current replacement.

The actual SQLite regression derives reverse dependencies from JavaScript
source imports, checks transitive and unrelated roots, mismatched roots,
immutable manifest changes, partial/unassessed source, foreign tenant
separation, source retirement and delayed replay across reopening.

This is an incremental recheck prioritization mechanism; HCIE distributed
orchestration, complete dependency capture, actual independent host
qualification and broad proof-cache acceptance remain open. The API is for
the trusted coordinator, never arbitrary submitted client instructions.

```sh
cd backend
node --test test/source-linked-formal-model.test.js
```
