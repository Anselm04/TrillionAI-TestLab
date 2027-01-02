# Scalable independent HCIE coverage replay

The protected coverage profile now accepts an operator-enrolled budget of
up to 100,000 map tasks and 100,000 driving steps, with the existing
bounded timeout (up to 120 seconds), capacity checks, sealed-inventory
requirements, and independent collector/reviewer worker identities.
These are configurable ceilings, not evidence that a particular host
or customer repository can finish within them.

Reduction verification calculates the exact node budget from the sealed
task count and fanout. It traverses by canonical level and position in
one SQLite read snapshot. Each group's child digests must identify the
expected contiguous child coordinates, and each group's counts and
status must equal its actual descendant counts. Every leaf is visited in
manifest order, its task and outcome digests are recomputed, and
unexpected or missing coordinates and concurrent database mutations
invalidate the review. No all-node identifier set or materialized
all-leaf list is required; traversal storage is bounded by fanout and
tree depth. Capacity loss, cancellation or insufficient node budget
fails closed before any coverage claim.

The coverage profile scans terminal queue evidence in bounded 128-row
pages rather than issuing one SQLite query for every leaf. Collector and
reviewer still independently consume separate enrolled queue,
reduction and source evidence; a successful recheck does not certify
the whole product, authorize deployment or establish semantic
completeness.

The focused tests exercise a real SQLite reduction with 10,001 tasks
(over 20,000 total nodes), reopen the database, recheck every task and
outcome, and refuse a recomputed false intermediate group, an orphan
coordinate, a concurrent modification and insufficient verification
budget. A separate 1,025-task fixture drives the actual two-role
loopback worker transport and real durable stores; both roles perform
their enrolled map observations, then the coverage profile checks their
separate retained evidence. It also asserts that queue reads do not
regress to one query per leaf.

Run:

```sh
node --test backend/test/hcie-reduction-store.test.js backend/test/hcie-distributed-run.test.js
```

Qualification on distinct intended physical hosts, production-scale
storage, line-count coverage and hostile workloads remains separate.
