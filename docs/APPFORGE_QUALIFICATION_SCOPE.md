# AppForge — initial functional qualification scope

AppForge is the first intended product submission. The versioned checklist in `backend/src/appforge-qualification.js` describes 19 proposed functional requirements based on the stated customer journey, spanning onboarding, subscription and credits, fixture generation, editing, preview, export, simulated deployment configuration, failure handling and customer history.

The authenticated read-only `GET /qualification/templates/appforge` endpoint exposes the checklist. The Flutter dashboard retrieves and displays the initial versioned scope without executing any test. Each requirement starts `NOT_EXECUTED`. No AppForge repository has been submitted, no product behavior is inferred from this checklist, and this is not a comprehensive qualification plan. Before actual qualification, confirm the scope against the selected AppForge revision and map independently defined tests to each applicable requirement. Missing mappings remain `NOT_TESTED` in the traceability report.

The `createAppForgeQualificationPlan` helper requires an immutable revision digest and accepts separately prepared test mappings. It does not execute tests, generate customer code, call live AI providers, bill customers or deploy any product. Use synthetic accounts, mocked providers and sandbox billing only. Additional platform, resilience, accessibility and other approved qualification requirements need separate explicit coverage accounting before release consideration.

## Read-only source baseline

The GitHub repository is `Anselm04/AppForge.` with a trailing period. Source
reconciliation inspected main at `b9916e59bfb22c858908cc13987bbc8f4e1558e9`.
Treat that Git commit as a source reference. The TestLab assessment uses the
separately calculated SHA-256 of the admitted immutable file manifest.
[AppForge source revision](https://github.com/Anselm04/AppForge./tree/b9916e59bfb22c858908cc13987bbc8f4e1558e9)

AppForge uses TypeScript, React/Vite, Express/tRPC, Drizzle/PostgreSQL and
Redis/BullMQ. The examined revision declares Node.js 22.22.1 or later,
npm 10.9.8, TypeScript 5.9.3, and Vitest 5 with jsdom. The npm lockfile SHA-256
is `eda84cd836e74048efbadbc4c7e0e2ea373866010cb9fa8bc30bc76819fc98f6`.
The standard TestLab Node.js profile executes the built-in Node test
command. AppForge's Vitest, database, Redis and browser paths require
separately qualified adapters and isolated service fixtures.
[AppForge manifest](https://github.com/Anselm04/AppForge./blob/b9916e59bfb22c858908cc13987bbc8f4e1558e9/package.json)

The reviewed Vitest profile uses the existing supervised Testkube queue and
AppForge qualification plan. Register the immutable workload fixture and suite
manifest, and bind unique full case names to the selected requirements. The
approved workload writes `vitest-report.json` with the Vitest JSON reporter
and uploads it as an execution artifact. The operator and reviewer can use
separately authorized `readVitestReport` clients. Both reads must return the
same bytes and the independently witnessed workload exit must agree with the
complete case inventory. The journal retains counts and digests. Missing,
skipped, duplicate and inconsistent cases leave the requirement unresolved.
The disposable reporter fixture uses Vitest 5.1.2, the version locked by
[AppForge revision `7782bb7`](https://github.com/Anselm04/AppForge./blob/7782bb7176f192ace6744ad58e905504e34dd97d/package-lock.json).
The source-only customer-flow contract on that revision ran separately with
the same reporter and passed 17 tests after the standard pipeline assembly.
AppForge revision admission and its PostgreSQL, Redis, browser and provider
fixtures still require their own acceptance evidence.

The examined backend authenticates directly against Supabase, verifies email
confirmation, and binds the verified external subject to an AppForge account.
Ordinary customer routes and owner routes use different checks. Enterprise
SSO has an explicit S256 PKCE exchange. Direct social authorization uses
a separate path and requires its own fixture. Design distinct scenarios for
provider verification, session revocation, owner TOTP, project ownership,
CSRF protection, and recovery. TestLab continues to use TrillionAI Identity
as its shared account authority.
[AppForge request context](https://github.com/Anselm04/AppForge./blob/b9916e59bfb22c858908cc13987bbc8f4e1558e9/src/_core/trpc.ts)
· [SSO service](https://github.com/Anselm04/AppForge./blob/b9916e59bfb22c858908cc13987bbc8f4e1558e9/src/services/supabaseSso.ts)

AppForge's own checks at this revision passed lint, type checking, Vitest,
disposable PostgreSQL, simulated Stripe persistence and isolated Docker flow.
Its security workflow ran the changed-history secret scan, dependency audit
and JavaScript/TypeScript CodeQL. The full-history scan was skipped. The
source inspection executed no AppForge build or test through TestLab. All
template requirements remain `NOT_EXECUTED`.
[AppForge CI](https://github.com/Anselm04/AppForge./actions/runs/48503353379)
· [AppForge security CI](https://github.com/Anselm04/AppForge./actions/runs/48503353268)

## Generated artifact evidence

For the exact artifact checks in [AF-SA-13](GEN1_GENERATED_PRODUCT_ASSURANCE.md), the operator can wrap an enrolled workload profile with `createGeneratedArtifactExecutionProfile`. Register the generated file inventory, dependency lockfiles, configuration, schema, final injected inputs, target, toolchain and expected artifact digest before dispatch. The wrapper verifies independently signed build reproduction evidence and requires a separate witness for the artifact the workload actually tested. It rechecks both on journal resume. The offline fixture demonstrates rejection of a substituted build and a separately substituted workload. Remaining property and environment coverage stays in the approved qualification plan.

## Qualification prerequisites

1. Confirm the [TestLab acceptance gates](PRODUCTION_READINESS.md) for source
   intake, managed authorization, isolated execution, evidence and independent review.
2. Select the authorized immutable AppForge revision, verify the Git commit
   and lockfile, and admit the file manifest through TestLab's
   bounded, tenant-scoped submission workflow.
3. Inventory architecture, test definitions and dependencies under that
   manifest. Record the AppForge license, vendored component licenses, and
   dependency notices as separate evidence.
4. Map the selected tests and environments to the requirement plan. The
   Vitest and service fixtures require an approved dependency cache,
   disposable PostgreSQL, Redis and Chromium, and synthetic provider data in
   the approved isolated environment. Record unresolved prerequisite checks
   explicitly before dispatch.
5. Retain exact test and toolchain identities and reconcile the resulting
   observations with the independent reviewer. Upstream CI remains source
   context for choosing scenarios. TestLab outcomes derive from its own
   executed, revision-bound evidence.
