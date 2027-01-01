# Durable HCIE map queue
A revision- and policy-bound SQLite queue schedules sealed chunk descriptors in bounded pages. Stable task IDs prevent duplicate enqueue and a durable quota bounds the task count. Atomic claims issue expiring fencing tokens. Expired claims retry only within the configured attempt budget and then become `INCOMPLETE`. The coordinator can renew a valid fence within the original attempt deadline. Results must bind the exact chunk identity, hash and policy. The queue records scoped analysis observations.

The trusted coordinator owns the SQLite queue and its clock. It reconciles expired work on claim. The [distributed worker workflow](HCIE_DISTRIBUTED_RUN.md) uses this queue with authenticated worker admission, network transport, independent review and persistent reduction.

## Restart during a remote lease

The queue records the authenticated worker ID, task fence and original attempt
deadline in the same transaction as each remote claim. The private admission
service checks surviving leases and active reviews when applying the worker
limit. A supervisor reopening the same queue can accept a renewal, deferral or
submission from the enrolled worker with its exact unexpired task and token.
A restart cannot extend the original attempt deadline. Stale leases still use
the existing bounded expiry and retry policy. A claim made before this schema
upgrade has no durable owner. New remote claims wait for such a lease to drain.

The protected queue stores no worker credential. Keep the original run identity,
worker enrollment and trusted clock on restart. Stop the previous supervisor
before reopening. This protocol does not allow concurrent supervisors or
guarantee connectivity during a private forward outage.
