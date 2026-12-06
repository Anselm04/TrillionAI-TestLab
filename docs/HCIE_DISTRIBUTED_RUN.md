# HCIE distributed worker operation

The trusted supervisor owns the source store, inventory, chunk database, map queue and reduction database. It drives `createHcieDistributedRun().step()` through indexing, scheduling and reduction. A local SQLite lock admits one supervisor per run and is released on process exit. Worker processes claim from the same durable map queue through its private listener. They cannot open the stores, select a tenant, request an arbitrary path or publish test verdicts.

## Admission and storage

Give each operator-approved run a dedicated coordinator, queue, inventory, source store and reduction directory. Create the queue with the run identifier, tenant, revision, analysis policy and task limit. Pass the same scope to the supervisor. Reopening a database with a different run, tenant or policy fails.

Use one protected `HcieRunAdmission` database for the fleet sharing the same capacity. It durably reserves retained run counts, logical source bytes, map task counts and worker slots across tenants and globally. The reservation takes effect before indexing or scheduling. The sealed inventory is checked against the run's source byte limit. The map queue limits its task rows and each result has a fixed size ceiling. Interrupted runs retain their reservations across restarts. Capacity is reclaimed through operator reconciliation after retiring the run and its storage.

The source-byte reservation covers declared input already captured by the trusted intake path. Apply intake admission before materialization. Put physical quotas and free-space monitoring on the source and database volumes, including SQLite journals and retained evidence. The logical reservation does not measure filesystem overhead, physical storage or worker model costs. Pass a fail-closed host capacity check to the supervisor.

## Private worker connections

Each service listens exclusively on IPv4 loopback. Use dedicated worker credentials for each run and an authenticated private SSH forward for workers on another host. Pin the coordinator host key and restrict the SSH account to the single listener port. Run the worker and its forward under a protected OS account with synchronized time. The worker client accepts only an IPv4 loopback origin with an explicit port and refuses HTTP redirects.

```sh
ssh -N -T -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:18787:127.0.0.1:18787 hcie-worker@coordinator.example
```

Invoke `runHcieRemoteWorkerOnce` with the local forwarded origin, the approved worker identity and secret, the pinned revision and policy digests, and a read-only analyzer. The worker verifies the descriptor and chunk digest. The coordinator rereads the immutable source independently before reviewing the observation. A rejected observation becomes incomplete. A stale lease cannot complete a task. Interrupted workers can be replaced after lease expiry without resetting the durable attempt count. Keep analyzer workloads within the lease deadline and enforce sandboxing and model budgets at the analyzer boundary.

## Qualification

The standard backend suite covers remote worker submission, retry after restart, tenant scope, storage admission and unchanged local operation. To qualify a pinned, operator-approved source tree, use a clean evidence directory outside the source and supply an independently recorded SHA-256 for the input revision.

```sh
node backend/test/hcie-repository-qualification.mjs \
  /absolute/source /absolute/new-evidence-directory "$REVISION_SHA256" 419430400
```

The qualification runs eight separate loopback worker processes and compares source accounting against an independently derived inventory. It records bytes, file and chunk counts, reviewer-backed map coverage, coordinator memory and elapsed time. It exercises source reads and evidence reduction without executing the submitted application. Physical host separation, private tunnel access, production quota enforcement and incremental reanalysis require their own direct acceptance evidence.
