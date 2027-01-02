# TrillionAI TestLab

**Product boundary: testing and factual evidence reporting only.** TestLab does not create, repair, edit, deliver, deploy or certify customer software. Customers return identified defects to their own builder, then resubmit a new revision for retesting. See [Tester-Only Contract](docs/TESTER_ONLY_CONTRACT.md).

Independent, local-first software testing laboratory for TrillionAI products and, eventually, externally supplied applications.

## Locked core architecture — Hierarchical Map-Reduce Analysis

[HCIE authoritative architecture](docs/LOCKED_HCIE_ARCHITECTURE.md) is the foundational large-repository analysis design. TestLab must inventory every submitted file, partition source into bounded units, consolidate assessments through a multi-level evidence hierarchy, and preserve reverse traceability to the original files and actual test runs. The repository now includes streaming source capture, persistent inventory and chunk storage, durable map queues, reduction storage and a local coordinator. Their bounded local regression evidence does not establish distributed or hundred-million-line production capacity. No claim of unlimited capacity or unexecuted coverage is permitted.

## Current scope: bounded trusted-project testing

The integrated runner executes Node.js built-in tests against **trusted, operator-approved** projects in restricted Docker containers. Local operator mode retains the original directory workflow. Optional embedded Identity mode adds provider-validated sessions, product grants, tenant report ownership, approved immutable source manifests, digest-pinned images and durable run/storage admission. The Flutter client can embed the shared Identity account component.

See [production engineering and acceptance](docs/PRODUCTION_READINESS.md) for configuration, controls and remaining blockers. Source modules, local tests, platform builds and actual product/device qualification are distinct evidence; this README's local-runner examples are not a complete inventory of every engineered component.

The authenticated `GET /languages` registry exposes identification support
and execution coverage with toolchain, platform and fixture evidence. See the
[language capability documentation](docs/LANGUAGE_IDENTIFICATION_FOUNDATION.md).
Authenticated `GET /languages/{languageId}/requirements` and
`POST /languages/verification-strategy` expose scoped engineering evidence
and exact-revision advisory planning in the [Flutter dashboard](docs/LANGUAGE_STRATEGY_DASHBOARD.md),
not execution permission or a completion percentage.

**Not production-ready and not a universal certification system yet.** A passing test suite does not establish complete functional, security, integration, infrastructure, or deployment readiness. The runner has not been approved to execute untrusted public code.

### Architecture

- `backend/src/server.js`: loopback-only Node.js HTTP API (requires TESTLAB_TOKEN)
- `backend/src/core.js`: workspace-safe path selection, isolated Docker runner, persistent evidence
- `backend/test/core.test.js`: runner and path validation tests
- `backend/test/e2e.mjs`: starts real API, invokes Docker, verifies sample tests and evidence retrieval
- `frontend/lib/main.dart`: Flutter dashboard for submitting a test job and viewing the JSON report
- `examples/node-sample`: deterministic sample app used for test verification
- `.github/workflows/ci.yml`: free-tier-friendly GitHub hosted checks on pushes and PRs

## Quickstart (trusted source code only)

Prerequisites: Node.js 22+, Docker Engine. Flutter 3.24+ SDK is optional.

```bash
git clone https://github.com/Anselm04/TrillionAI-TestLab.git
cd TrillionAI-TestLab
cd backend
npm test
export TESTLAB_TOKEN="$(openssl rand -hex 32)"
npm start
```

In another terminal:

```bash
curl -sS http://127.0.0.1:8787/health
curl -sS -X POST http://127.0.0.1:8787/runs \
  -H "Authorization: Bearer $TESTLAB_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"project":"node-sample"}'
```

For sample projects stored elsewhere set `TESTLAB_WORKSPACE_ROOT` to an absolute path before starting the API. Reports go to `backend/reports/` unless `TESTLAB_REPORT_ROOT` is provided.

On a Linux machine with Docker, the repository integration check can be executed as:

```bash
TESTLAB_TOKEN="$(openssl rand -hex 32)" node backend/test/e2e.mjs
```

The default Flutter UI uses the local operator token. Account-enabled builds use the embedded Identity component and a pinned HTTPS API origin; see the configuration and qualification limits in the production acceptance record. CI platform compilation is separate from signed releases and native callback acceptance.

## Critical isolation and cost limitations

- Docker hardening is **not** adequate isolation against deliberately malicious repositories. Do not allow untrusted code until VM/microVM workers, outbound network isolation, resource and time quotas, and strong cleanup are engineered and independently verified.
- The runner disables container networking, uses a read-only project mount, drops privileges and Linux capabilities, enforces CPU/memory limits, and records evidence.
- No secrets or real production access should ever be supplied to a test workspace.
- GitHub Actions does not deploy anything. CI uses standard hosted runners; applicable GitHub usage limits still apply.
- This prototype recognizes `PASSED`, `FAILED`, `TIMEOUT`, and `INFRASTRUCTURE_ERROR`. A passing suite is **not** production approval.

## Expansion plan

1. Integrate the existing durable execution, mobile job, HCIE persistence and evidence modules into a complete tenant-scoped customer workflow, including cancellation, retention and recovery acceptance.
2. Strongly isolated workers and coverage contracts for Flutter, Node.js, Python, web apps and databases.
3. Real browser/mobile/API E2E testing, security scans, permission isolation, payments sandbox, load and fault testing.
4. Repeatable requirements-to-test traceability and tamper-evident factual reports; no release approval or guarantees.
5. Pluggable language/application adapters (including games, desktop, mobile, SaaS, infrastructure and AI agents), with clear *unsupported/untested* results until their test adapters are validated.

Every adapter must report the exact environment, supported test capabilities, evidence and known omissions. **UNTESTED is never PASS.**

## Locked active engineering

- [Autonomous Formal Verification and Mathematical Assurance Engine](docs/DEFERRED_FORMAL_VERIFICATION_ENGINE.md) — registered bounded solvers, signed evidence and implementation-linked fixtures are in use for specific properties. The [completion register](docs/ENGINEERING_COMPLETION_REGISTER.md) tracks remaining source engineering. Independent qualification and production validation have separate status.

- [Cross-product technology intelligence qualification](docs/TECHNOLOGY_INTELLIGENCE_QUALIFICATION.md) — TI-01–TI-12 cover differential and mutation testing, independent verifier accuracy, formal assurance, identity, durable agents, knowledge, routing, security, workspaces, component composition and compliance evidence. These requirements protect the reliability of test conclusions and supplement existing formal and universal-language milestones; implementation and actual qualification evidence remain required.
