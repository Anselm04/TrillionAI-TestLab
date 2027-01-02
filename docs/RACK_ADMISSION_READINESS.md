# Policy-scoped rack admission and fresh inventory

The durable rack inventory can contain ready devices from an earlier host
configuration. Previously, the claim selected the lexicographically first
idle device and checked the current transport allowlist only afterward. A
removed device could therefore make a valid managed poll take a job and
then fail allocation even while another approved ready device existed.

The coordinator now applies the host, platform, fresh host and device
heartbeats, idle state integrity, and current bounded transport allowlist
inside one SQLite candidate query. Only devices matching *all* predicates
participate in the deterministic device-ID ordering. The claim transaction
preserves the unique active job index and original fencing behavior. Poll
readiness uses the same candidate predicate; it cannot be supported by an
ineligible row. A trusted local call without an allowlist retains its
operator-only behavior. An empty allowlist has no candidates, and malformed
or oversized allowlists are refused.

Each HTTP rack listener starts with no current host inventory. The worker
must deliver a fresh authenticated heartbeat with only its approved devices
before either poll or claim can admit new work. Persisted inventory remains
available for audit and stale-lease fencing, not new work authorization by a
new listener. Reopening the same listener object clears readiness again. An
invalid associated job heartbeat withdraws admission readiness until the
host sends an accepted heartbeat; draining still accepts cleanup/completion
under the existing independent review checks. Readiness also expires at its
normal persisted deadline and is checked again after asynchronous managed
Identity authorization. These are scoped software controls, not physical
hardware presence or hardware-level fencing.

A leased row missing fresh device observation, a live host record, a valid
lease expiry, or its intact token/job/fence binding becomes QUARANTINED, not
IDLE. Such a lease cannot complete or recycle the device, even after another
heartbeat. Missing host rows remain visible and unavailable in inventory.
An inconsistent idle row or exhausted fence is never a candidate. The
independently signed offline maintenance procedure remains separately
required to recover a quarantined fence.

The regression suite uses actual SQLite state and local authenticated HTTP
with simulated device identifiers. It proves the original stale-row
starvation, selection under a bounded changed allowlist, foreign
host/platform denials, malformed binding and readiness refusal, stale
completion rejection, listener restart freshness, and managed queue
preservation (including tenant/Identity grants and signed mobile review).
It does not exercise physical devices, customer jobs, or real provider
settlement.
