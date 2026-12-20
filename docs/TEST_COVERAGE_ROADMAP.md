# TestLab capability expansion and factual coverage

TestLab's priority is trustworthy, repeatable **testing**, never building, repairing or deploying submitted products.

## Capability states

- `NOT_IMPLEMENTED`: no executable, validated adapter.
- `PARTIAL`: some executable checks exist, but broad domain coverage is not established.
- `NOT_EXECUTED`: an available or planned test has not run against the submitted revision.
- `PASSED` / `FAILED`: one named executed check, supported by machine-collected evidence.
- `TIMEOUT` / `INFRASTRUCTURE_ERROR`: inability to complete a valid test observation.

The `backend/src/capability-registry.js` module is the machine-readable inventory. It intentionally advertises only Node.js built-in tests as currently executable. The authenticated read-only `GET /capabilities` endpoint and Flutter capability view expose this declared local-runner catalog. This is not an inventory of every experimental component, a runtime availability probe, or evidence that a customer's tests have been run.

## Expansion order, based on risk and dependencies

1. **Worker trust boundary:** guest-isolated execution, immutable submitted revision, sandbox teardown, no production secrets, immutable evidence retention.
2. **Evidence quality:** separate stdout and stderr, command/exit status, tool/version attestations, tamper-evident signatures, checks against intentionally faulty fixtures.
3. **Functional:** real browsers and mobile devices, contract tests, event and database integration, user journey test manifests.
4. **Security:** access control, authentication, API misuse, injection, secrets, dependency advisories, and supply chain provenance.
5. **Data and financial correctness:** concurrency, idempotent payments, isolation, migrations, retention and recovery.
6. **Resilience:** disruption, retry, network partitions, restoration, backup verification and resource exhaustion.
7. **Performance:** load, stress and long-duration tests with reproducible resource budgets and measurements.
8. **Cross-platform:** Flutter, Android, iOS, desktop, games, services and additional language families.
9. **Test-quality calibration:** mutation testing, known-bad fixture suites, flaky test detection, independent reproductions and regression comparisons.
10. **Agent-assisted testing:** read-only application analysis, generated test scripts in isolated test workspace, and prioritized exploratory testing that never changes submitted source.

11. **Formal mathematical verification:** required owner-activated engineering milestone following current in-flight work and existing trust/evidence dependencies. Implement [FV-01–FV-06](DEFERRED_FORMAL_VERIFICATION_ENGINE.md) before TestLab engineering closure; FV-07 is ecosystem qualification.

Each adapter must first prove it can detect intentionally failing cases as well as passing ones. Do not announce a capability until real CI execution and tests support that specific claim.

The registered Chromium accessibility assessment covers declared computed names, roles, keyboard order and observed outline changes within one stable frame. Run `TESTLAB_CHROMIUM_BINARY=/absolute/path/to/chromium node --test backend/test/browser-accessibility-profile.test.js` with a sandbox-enabled Chromium installation. The profile records scoped findings with separate local reproductions. Broad browser coverage, assistive technology interoperability and WCAG conformance remain open.

The registered HTTP contract profile checks named read-only routes for exact status, JSON media type and declared top-level field types. It binds collection and independently replayed findings to an immutable fixture and environment. It records response digests without retaining body contents. Run `node --test backend/test/http-contract-profile.test.js` for local service qualification. Broader contract schemas, authenticated transactions, databases and connected microservice environments remain separate coverage requirements.

The registered HTTP profile can also sample one read-only loopback route in a bounded series of concurrent rounds. The registered budget pins the request count, concurrency, round spacing and p95 ceiling. Collection reports aggregate timing and contract failures. The separate reviewer fixture repeats the workload and must reproduce the threshold and contract findings. Coverage is limited to the registered loopback fixture and configured workload. Sustained soak, production throughput, resource utilization and intended service capacity remain open.

## Product boundaries

TestLab returns observed findings and reproduction steps to the customer. Their builder may repair an application externally; TestLab retests the next submitted revision. No automated repair, deployment, release approval or software guarantees. No risk probability figures.

## Cost control

Continue with open-source tools and ordinary public-repository CI checks. Large stress tests, external platforms, cloud test devices and paid AI models require bounded budgets and explicit authorization before usage.

## Mandatory universal language semantic intelligence

Owner activated 2026-12-08: [LANG-01–LANG-50](UNIVERSAL_LANGUAGE_SEMANTIC_INTELLIGENCE.md) are active engineering requirements before TestLab engineering closure. Reconcile existing HCIE and adapters, finish in-flight work, then qualify semantic analysis, native language testing and implementation-linked verification in dependency order. Do not confuse source ingestion or worker throughput with semantic comprehension.

Extended assurance LANG-26–LANG-50 is owner-approved and mandatory wherever applicable: binary/source correspondence, reproducible builds, specifications and independent oracles, differential/fuzz testing, abstract interpretation, proof composition, temporal/numerical/embedded verification, trusted toolchains, runtime monitoring, simulation, adapter governance, calibration, privacy, interoperability and whole-system assurance. Reconcile overlapping requirements, record explicit applicability and independent evidence; no duplicate engineering or universal correctness claims.


## Cross-product technology intelligence

[TI-01–TI-12](TECHNOLOGY_INTELLIGENCE_QUALIFICATION.md) are active engineering requirements. Prioritize verifier correctness and formal proof integration within the existing trust and evidence dependency order. Every applicable product must be independently tested against its actual revision; never infer system correctness from isolated component checks.
