# Reviewed native semantic evidence in whole-system cycles

The fixed native static profile now binds its canonical test identity,
environment identity and evidence kind into the signed enrollment and
independent replay receipt. The reviewed capability registry rejects an
operator mapping that changes these fixed identities. These observations
can be used directly by the existing scoped durable whole-system plan
without a second queue or customer-source dispatch path.

For every cycle-bound static-native observation, the journal coordinator
revalidates its stored original evidence at the coverage assessment boundary.
This includes fresh observations, not solely those resumed after restart.
Other evidence profiles retain the existing review semantics to avoid
unnecessary duplicate independent runtime executions.
A receipt collected earlier in a cycle can be revoked while a different
component is being reviewed; it then cannot satisfy the property.
Historical observations remain intact and no duplicate execution is
allocated by reopening the original cycle. A new enrollment or changed
revision is a separate plan, not a retroactive pass.

Static native fixture evidence is explicitly tagged
`STATIC_NATIVE_SEMANTIC_FIXTURE`, with `executedCustomerSource:false`,
in the existing reviewed-check evidence summary. This is not runtime
execution of the customer application. Retain the existing whole-system
`NOT_ASSURED` and no-deployment flags.

Local tests use actual parse5/css-tree and WABT/V8 observations, separate
Ed25519 reviewer authority and private SQLite governance/journal databases.
Two components in one approved project cycle are reviewed, resumed after
restart, and rechecked without new work. Revocation during a later
component's review withholds the first fresh observation. Relabelled
test/environment and cross-project access are rejected. Existing HTTP,
SQLite, model-catalog and dependency-review regression tests also pass.
The boundary is a revalidation at assessment time, not a transaction
across all external stores or continuous production monitoring.

Qualification: 42 focused regressions (including original runtime reviewer
call counts) and 1,467 integrated actual-toolchain tests passed, 78 gated,
zero failed (1,545). The initial broad revalidation attempt duplicated
legacy independent runtime review; constrained the new assessment check to
static-native evidence and reran all existing tests before qualification.
