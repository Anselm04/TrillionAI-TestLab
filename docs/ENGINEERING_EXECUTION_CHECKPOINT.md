# Engineering execution checkpoint

## Registered native object build replay

Reuse the existing signed reproducible-build verifier rather than introducing
a second custody system. `backend/src/native-object-replay.js` compiles only
fixed operator-owned C and C++ fixtures to relocatable ELF objects using an
enrolled compiler driver, frontend and assembler. The exact byte hashes,
configuration, target and supplied revision bind the resulting artifact scope.
It refuses unregistered fixtures and arbitrary source/commands, rejects changed
pins and cancelled or unsuccessful compilation, and reads a bounded object
without executing it. The tests compare its ELF metadata with actual `readelf`
and independently sign the two clean local invocations with distinct fixture
keys; changed source, substituted bytes and stale scope are rejected.

Reproduce using Node and the trusted installed GNU compiler/binutils:

```sh
TESTLAB_NATIVE_REPRO=1 node --test --test-name-pattern 'native object' backend/test/systems-language-frontends.test.js backend/test/language-requirement-trace.test.js
node scripts/testlab-language-trace.mjs
```

Local GCC/G++ 14.2.0 and GNU assembler 2.44 passed the four focused tests.
The existing hosted systems-language job enables the native fixtures through
`TESTLAB_SYSTEMS_COMPILERS=1`; consult exact-head CI before merging. Existing
Go 1.27.5 reproducible-build fixtures are linked in the trace without changing
their scope. 552 partial cells, 233 missing registered capabilities and 1,565
unassessed cells remain across 2,350 applicable cells. Zero fully verified.
No arbitrary customer compilation, native execution, complete compiler trust,
independent host acceptance or general source-to-binary proof. Next extend
registered evidence to additional supported toolchains with actual positive and
negative native fixtures and independent worker/reviewer custody.

## Reconciled requirement accounting for PR #408

Preserve the local bounded subsets, structured syntactic records and Python
occurrence review below. The register now separates 541 partial cells, 233
missing registered capabilities and 1,576 unassessed cells across 2,350
applicable combinations. Zero are fully verified, exempt or declared
externally blocked. Missing enrollment is not proof of an external dependency,
and limited shared guard behavior does not establish implementation closure.
The actual intended-host/provider requirements remain in the deferred register.

Reproduce:

```sh
node --test backend/test/language-closure.test.js backend/test/language-requirement-trace.test.js
node scripts/testlab-language-trace.mjs
```

Next: continue from the existing registered language profiles, targeting actual
semantic/type/binding and execution evidence, not new generic status assignments.
Reconcile the unassessed cells against reusable source before adding adapters;
add bounded positive, negative and independently reproduced fixtures. Preserve
all current partial evidence, the tester-only boundary, exact revision binding
and the fail-closed release state. No deployment or spending.

## Structured syntactic evidence for bounded parsers

`structuredSyntaxEvidence` projects declaration spans, syntactic successors
or alias reads from the parsers already registered for 41 languages. A
rejected import stays `NOT_RECORDED`. The record keeps `executed: false`,
`semanticAnalysis: NOT_IMPLEMENTED`, `proof: NOT_A_PROOF` and
`productionReady: false`. This is not name resolution and not a semantic
analysis. WebAssembly still has no structured evidence profile here because
its validator is a separate binary check. Reproduce with Node v22.24.0:

```sh
node --test backend/test/structured-syntax-evidence.test.js backend/test/language-requirement-trace.test.js
```

Independent qualification remains `NOT_QUALIFIED`. Zero language cells are
fully verified. The implementation revision is `c52cd36`.

## Python occurrence reasons on the paired import fixture

`candidates()` now classifies caller-supplied lexical rows for one reviewed
import set. A module-scope read joins a top-level declaration candidate only
when that name has no earlier assignment in the same scope. The read after
`first = 2` stays `OCCURRENCE_AFTER_ASSIGNMENT_UNRESOLVED`. The read inside
`wrapped` stays `DIFFERENT_SCOPE_UNRESOLVED`. The import under `if flag`
stays `NON_TOP_LEVEL_IMPORT_UNRESOLVED`, and its read stays
`CONDITIONAL_OR_NESTED_IMPORT_UNRESOLVED`. Each unresolved read carries that
status as `reason`. The first `first()` read remains a same-scope candidate.
`executed` stays false and `runtimeResolution` stays `NOT_EVALUATED`. Cache
reuse stays unauthorized. A changed provider still marks the client stale
through `compareSubmittedDependencyImpact`. This is not name resolution.
The implementation revision is `e824d71c2f7c167e32eb368d80b3c066ebc89f39`.
The pinned CPython 3.12.8 worker was not re-executed. This host's Node is
v22.24.0. Reproduce with:

```sh
node --test backend/test/python-import-review.test.js
node --test backend/test/python-semantic-replay.test.js backend/test/python-submitted-imports.test.js backend/test/semantic-source-review.test.js
node scripts/testlab-language-trace.mjs python
```

## Bounded components for every grammar-only language

The 20 languages that previously had only a native grammar registration now
also have a local bounded component in `backend/src/grammar-bounded-subset.js`.
Each one parses one explicit subset, records declaration ranges, and, where
the subset has a branch, records syntactic then/else successors. Imports are
rejected and not followed. Source is not executed. `semanticAnalysis` stays
`NOT_IMPLEMENTED`. The native `grammar-syntax` profile remains the first
parser registration. Vyper keeps `vyper-reviewed-statement-flow` and adds
syntactic data-flow from this subset. Reproduce with:

```sh
node --test backend/test/grammar-bounded-subset.test.js backend/test/language-capabilities.test.js backend/test/language-requirement-trace.test.js
```

These checks passed locally on Node 22. They are not Tree-sitter qualification,
not a compiler run, and not a release.

## Same-scope Python import occurrences

`joinPythonImportOccurrences` attaches a reviewed top-level import candidate
only to a module-scope read that has no earlier assignment of that name in
the same scope. A later read, a function-local shadow, a conditional import
and an ambiguous declaration stay unresolved. `assessPythonReviewFreshness`
marks the previous client observation stale when the declared dependency
graph says the provider changed. Cache reuse stays unauthorized. Runtime
resolution stays `NOT_EVALUATED`. Reproduce with:

```sh
node --test backend/test/python-import-occurrences.test.js backend/test/python-import-review.test.js
```

The pinned CPython 3.12.8 worker was not re-executed for this join. This host
has CPython 3.10.22. Do not describe the join as name resolution.

## Cross-file Python review on the tree after PR #406


The clean code revision `516a794e5e1f3e26af52764821e5205c5b4db3c2`
implements the repeated-alias and changed-provider case described below.
Commit `c02d688` also indexes aliases within the same statement.
Use the [completion register](ENGINEERING_COMPLETION_REGISTER.md) and
[adapter contract](PYTHON_AST_ADAPTER.md) for the evidence and limits.
Reproduce the scoped tests from the root using Node 22 and CPython 3.12.8.

```sh
(cd backend && npm ci)
node --test backend/test/python-import-review.test.js backend/test/python-semantic-replay.test.js backend/test/python-submitted-imports.test.js backend/test/semantic-source-review.test.js backend/test/language-requirement-trace.test.js backend/test/submitted-dependency-impact.test.js
node backend/test/python-semantic-source-e2e.mjs "$(command -v python3.12)"
node scripts/testlab-language-trace.mjs python
```

Next extend the paired fixture with an alias read followed by a local
reassignment and a second read. Test function-local shadowing and a
conditional import. Join lexical evidence to the candidate only for the
same scope and occurrence, confirm provider invalidation using the
submitted dependency graph and require unresolved status for conditional
or ambiguous bindings. Do not infer runtime behavior or cache reuse.
External gates in the previous checkpoint remain open.

## Source checkpoint after PR #405

The source tree at `f258eae4d0df9e62b46630593a6f0da416050c94` includes
[#400](https://github.com/Anselm04/TrillionAI-TestLab/pull/400) through
[#405](https://github.com/Anselm04/TrillionAI-TestLab/pull/405).
Use the [completion register](ENGINEERING_COMPLETION_REGISTER.md) for
qualification and release gates. Earlier checkpoints describe historical
states. The [language evidence](LANGUAGE_EVIDENCE_CHECKPOINT.md) lists
all 47 registrations and all 50 requirements.

### Next software acceptance

Start with the existing submitted Python import resolver and review
fixtures. Reproduce them on Node 22 from the repository root.

```sh
node --test backend/test/python-submitted-imports.test.js backend/test/python-semantic-replay.test.js backend/test/semantic-source-review.test.js
node scripts/testlab-language-trace.mjs python
```

Add a controlled two-file case with repeated aliased imports, then change
only the provider declaration. Require a stale client binding to become
unresolved until a fresh observation covers both files. Verify source,
tenant, revision, analyzer and alias evidence before admitting a
cross-file result. The current single-file projection cannot establish
cross-file identity. Keep runtime resolution and general coverage open.

### External acceptance

Qualify physical Android and iOS devices, signed callbacks, cleanup and
crash handling, separately operated execution and reviewer hosts, and the
real storage restoration and retention procedures. Use the registered
Identity and provider sandbox for independently observed account and
commercial journeys. Do not switch on live payments or expose a public
execution service. These are additional gates alongside open software
requirements.

## Distributed reviewed grammar integration

Live baseline `4a88c8e5afef1a0bc37fbefba30bf3643db083de` includes #395 and
#396. The revision-bound trace measured 47 languages, 50 requirements,
182 partial combinations and 2,168 unassessed combinations. No capability
classification was promoted in this batch.

Branch `engineering/hcie-reviewed-native-grammar` integrates the existing
independently reproduced native parser bundles with the distributed
coordinator. A trusted tenant enrollment supplies the original reviewed
observation. The coordinator checks immutable source bytes and exact file and
revision scope before chunking, and persists the grammar policy binding for
restart. Coverage registrations bind both runs to the same grammar policy.
The hosted native grammar fixture exercises the resolver with real worker and
reviewer accounts. See the PR checks for exact-head qualification.

The distributed grammar batch merged in
[PR #397](https://github.com/Anselm04/TrillionAI-TestLab/pull/397) at
`65b9728f245054bd0cae1e0037dd7daefc2c63e8`. The merge tree matched the combined
Rust and HCIE candidate with 915 passing backend tests and 45 gated skips.
The exact PR head passed the [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52514747132),
[VM](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52514747031)
and [volume](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52514747004) workflows.
Physical, provider, and production acceptance remain in the deferred register
and existing owner gates.

## Current — integrated language evidence, 2026-12-29

Base `678b6ca4715144eaaf231965dd80c1628abeaf57`. This combines the work in #385–394. Scala syntax and flow now share expression ranges. Lexical reads and calls retain identifier locations. Any submitted diagnostic withholds all bindings, calls and types. Flow remains syntactic, with reaching definitions undecided. GraphQL field and operation ranges include closing delimiters. The requirement trace counts all 2,350 cells and keeps partial evidence separate from completed work.

Local Node 24.24.0 verification passed all 16 bounded Scala analysis tests. Consult GitHub checks for the integrated revision. Independent language qualification, physical devices, production capacity, seL4/l4v and owner-product release remain open. Next language work is bounded syntactic flow for a grammar-only profile.

## Batch 8 — bounded C# subset


Source is the rebased Batch 7 head `53bf6179170f8336b564d9248c31b1089ecc5a8b`. The C# subset commit on this branch is `03eef5a4500c731b71033ba83e7ef4a21fc94bc7`. It was replayed from `b0bab40bd35844039969ddc3c59e29122d763584` and the branch tree is `a3f1ca4d35b7ac99a378073ffa10389f26183358`. This is not C# language qualification, a compiler, execution, or a release.

The bounded C# frontend parses one file of methods, explicit `int` and `bool` parameters and locals, `if` and `return`. Declaration ranges are byte offsets in that subset. `using` and `namespace` are rejected and are not loaded. Classes, calls, loops, member access and strings stay outside the subset. `semanticAnalysis` stays `NOT_IMPLEMENTED`. Reaching definitions stay `NOT_DECIDED`. The independent sample review reproduces one report and blocks a changed rerun. That agreement is not certification and not fixture qualification of C#. Scala is now the registered language in the requirement trace with no parser.

Pull request 371 merged at `38a9d01c26122c2147f9c3d6183bec807454452a`. Its tree equals `2fd311cc54188774572fbe84637dd3826fd3aeb1`: `1fcbe547cd547267661d7a70f4b05b9aae6258d2`. CI [52397231370](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397231370) and VM qualification [52397231374](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397231374) succeeded on that head. `isolated-node-execution` job `162076370980` completed `Qualify verified customer submission worker and independent review in real VMs`. Pull request 372 was rebased onto that main as `7e70d79fd850cb28e9885bcc3e32ec8af1bdbb32`, tree `a655769a9c0fcbb8c36caee3ad8bfbf65e3b32da`, the same tree as the previously qualified `62376f0bbf758328f045282d5475a5ef37367988`. The replay cancelled the first workflows on the new SHA. Live runs [52399005802](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52399005802) and [52399005884](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52399005884) were queued and are not a pass. Later branches were replayed with unchanged trees: 373 `3129a70bd7255ac545507e9f04a995563e2dcca4`, 374 `2fb4ac702110e95e76bad47709c38f6910ecf6d1`, 375 `d2885dab66717102285e8d6549e5f2e4b4983782`, 376 `53bf6179170f8336b564d9248c31b1089ecc5a8b`. Do not merge 372 until those live runs succeed on `7e70d79fd850cb28e9885bcc3e32ec8af1bdbb32`.

Local verification on Node v22.24.0:

- `node --test backend/test/csharp-bounded-syntax.test.js backend/test/kotlin-bounded-syntax.test.js backend/test/language-capabilities.test.js backend/test/language-requirement-trace.test.js`: 13 passed, 0 failed.

Next checkpoint: Scala remains the missing-parser control. Do not describe this subset as the C# language, semantic analysis, or execution.

## Batch 7 — bounded Kotlin subset

Source is Batch 6 head `b0588e89ca3ee6d653ad2ab1c06c595933bb90b5`. The Kotlin subset implementation is `d41e301d2e39c08779dd00cba385097ae66addaf`. This is not Kotlin language qualification, a compiler, execution, or a release.

The bounded Kotlin frontend parses one file of functions, explicit `Int` and `Boolean` parameters and locals, `if` and `return`. Declaration ranges are byte offsets in that subset. `import` and `package` are rejected and are not loaded. Classes, calls, loops, member access and strings stay outside the subset. `semanticAnalysis` stays `NOT_IMPLEMENTED`. Reaching definitions stay `NOT_DECIDED`. The independent sample review reproduces one report and blocks a changed rerun. That agreement is not certification and not fixture qualification of Kotlin. C# is now the registered language in the requirement trace with no parser.

Pull request 371 CI [52397231370](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397231370) succeeded on `2fd311cc54188774572fbe84637dd3826fd3aeb1`. VM qualification [52397231374](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397231374) was still in progress when this section was written: `isolated-node-execution` and `isolated-python-ast-execution` had not finished. Do not merge 371 until that VM run succeeds. Pull request 372 head `62376f0bbf758328f045282d5475a5ef37367988` has its own successful CI [52397274516](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397274516) and VM [52397274486](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397274486). On that head, `isolated-node-execution` job `162076508304` completed the step `Qualify verified customer submission worker and independent review in real VMs`. That does not qualify 371's head and does not survive a later rebase unchanged. This host has no QEMU guest.

Local verification on Node v22.24.0:

- `node --test backend/test/kotlin-bounded-syntax.test.js backend/test/assembly-bounded-syntax.test.js backend/test/language-capabilities.test.js backend/test/language-requirement-trace.test.js`: 13 passed, 0 failed.

Next checkpoint: C# remains the missing-parser control. Do not describe this subset as the Kotlin language, semantic analysis, or execution. Merge 371 only after VM run 52397231374 succeeds, then rebase 372 onto that main without replaying the already merged commit.

## Batch 6 — bounded assembly subset

Source is Batch 5 head `95d6aa5a24c42ff4599c784f6cad4abfffaebd68`. The assembly subset implementation is `98e5d6ffd8b632d1b846e57f0daafd8aa3956b0f`. This is not an assembler, an architecture, execution, or a release.

The bounded assembly frontend parses one file of `.text`, `.globl`, labels, `nop` and `ret`. Declaration ranges are byte offsets in that subset. `#include` and `.include` are rejected and are not loaded. Other directives, mnemonics and operands stay outside the subset. `architecture` and `languageVersion` stay `NOT_DETERMINED`. `semanticAnalysis` stays `NOT_IMPLEMENTED`. Reaching definitions stay `NOT_DECIDED`. The independent sample review reproduces one report and blocks a changed rerun. That agreement is not certification and not fixture qualification of assembly. Kotlin is now the registered language in the requirement trace with no parser.

Batch 1 is on main. Merge `f57aab57657e32b8994013fb4b230f4f8660e354` has the same tree as `2f68ae716f1adbde880c1c036a60fa849c63272d`: `32ae76c151f7b9f112a342888ee56c3f6c45c4a3`. `ios-simulator` attempt 2 on [run 52388016737](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52388016737), job `162073793120`, completed successfully. Attempt 1, job `162045136978`, never acquired a runner. The job was not removed.

Pull request 371 head `2fd311cc54188774572fbe84637dd3826fd3aeb1` is the post-rebase source. Its earlier green checks were on `2645cc363dea8bf26b85389f451ed1bdebc37931` and do not qualify this head. [CI 52397231370](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397231370) was queued and [VM qualification 52397231374](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52397231374) was in progress when this section was written, including `isolated-node-execution`. That job is the submission VM fixture. It is not a pass until it completes on this head. This host has no QEMU guest, so `backend/test/submission-vm-e2e.mjs` was not repeated locally.

Local verification on Node v22.24.0:

- `node --test backend/test/assembly-bounded-syntax.test.js backend/test/language-capabilities.test.js backend/test/language-requirement-trace.test.js`: 10 passed, 0 failed.

Next checkpoint: Kotlin remains the missing-parser control. Do not describe this subset as assembly language support, an assembler, semantic analysis, or execution. Do not merge pull request 371 until CI run 52397231370 and VM run 52397231374 succeed on `2fd311cc54188774572fbe84637dd3826fd3aeb1`.

## Batch 5 — bounded Ada subset

Source is Batch 4 head `eb152c44b0efb51d94f27a86693725648497126f`. This is not Ada language qualification, execution, or a release.

The bounded Ada frontend parses one file of functions, parameters, locals, `if` and `return`. Declaration ranges are byte offsets in that subset. A `with` or `use` context clause is rejected and is not loaded. Packages, calls, loops and strings stay outside the subset. `semanticAnalysis` stays `NOT_IMPLEMENTED`. Reaching definitions stay `NOT_DECIDED`. The independent sample review reproduces one report and blocks a changed rerun. That agreement is not certification and not fixture qualification of Ada. Assembly is now the registered language in the requirement trace with no parser.

`ios-simulator` on [run 52388016737](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52388016737) did not fail a build. Attempt 1, job `162045136978`, stayed queued, never received a runner (`runner_id` 0, no steps), and was cancelled. The check annotation is `The job was not acquired by Runner of type hosted even after multiple attempts`, with the notice `Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.` That is not the workflow concurrency cancellation, not `timeout-minutes`, and not a reason to drop the iOS job. The same `macos-15` label completed on 20 December 2026. Attempt 2, job `162073793120`, later completed successfully, and pull request 370 was merged. See Batch 6 for the merge commit. This paragraph is the historical diagnosis, not an open gate.

Hosted `isolated-node-execution` runs `backend/test/submission-vm-e2e.mjs` after building the pinned guest. That job had passed on the pre-rebase heads of pull requests 370, 371, 372 and 373. After those branches were rebased onto main `f57aab57657e32b8994013fb4b230f4f8660e354`, those earlier green runs do not qualify the new heads. Batch 6 records the runs that were still open. This host still has no QEMU guest, so that fixture was not repeated locally.

Local verification on Node v22.24.0:

- `node --test backend/test/ada-bounded-syntax.test.js backend/test/language-capabilities.test.js backend/test/language-requirement-trace.test.js`: 10 passed, 0 failed.

Next checkpoint at the time of this section: Assembly was the missing-parser control, and Batch 1 was not merged until the rerun `ios-simulator` job executed its steps. Both of those later changed. Batch 6 is the live checkpoint.

## Batch 4 — bounded Zig subset

Source is Batch 3 head `870436b905f1bbd2fa6113015257e844cc9c8dd0`. The Zig subset implementation is `2191c9bf323333069cbb2bf9630fc6744708ece3`. This is not Zig language qualification, execution, or a release.

The bounded Zig frontend parses one file of functions, parameters, `const` and `var` locals, `if` and `return`. Declaration ranges are byte offsets in that subset. `@import` is rejected and is not loaded. Structs, loops, calls and strings stay outside the subset. `semanticAnalysis` stays `NOT_IMPLEMENTED`. Reaching definitions stay `NOT_DECIDED`. The independent sample review reproduces one report and blocks a changed rerun. That agreement is not certification and not fixture qualification of the Zig language. Ada is now the registered language in the requirement trace with no parser.

Local verification on Node v22.24.0:

- `node --test backend/test/zig-bounded-syntax.test.js backend/test/dart-bounded-syntax.test.js backend/test/language-capabilities.test.js backend/test/language-requirement-trace.test.js`: 14 passed, 0 failed.

Next checkpoint: Ada remains the missing-parser control. Do not describe this subset as the Zig language or as execution. Batch 1 is not merged while `ios-simulator` has not executed. Hosted VM qualification succeeded on `2f68ae716f1adbde880c1c036a60fa849c63272d`.

## Batch 3 — local component and compliance evidence

Source is Batch 2 head `2645cc363dea8bf26b85389f451ed1bdebc37931`. Main is still `7f87f0f6b86e296ee27b47318ba222d063adc8e0`. This is not package-registry qualification, a compliance certification, or a release.

- TI-11 now executes local component files. Provenance, composition, rollback, and the resource measurement are read back from those files. The recorded outcomes cover a matching candidate, substitution, missing provenance, baseline mismatch, a behavior change, a missing companion, a missing rollback, and a missing measurement. `integratedProduct` stays `NOT_TESTED`.
- TI-12 now executes local compliance files. A document without the independent byte check stays document-only. A matching export can be recorded. A flipped export fails integrity. A stale timestamp, a missing export, and a record without its scope stay incomplete. `documentsAreNotControls` stays true and `effectivenessClaim` stays false.
- Both profiles replay through the existing technology-intelligence reviewer. A changed component digest is `COMPONENT_MISMATCH` and is not a pass. `productionReady` and `deploymentAuthorized` stay false.

Local verification on Node v22.24.0:

- `node --test backend/test/component-evidence-execution.test.js backend/test/technology-intelligence-profile.test.js backend/test/component-contract-accounting.test.js backend/test/compliance-evidence-accounting.test.js`: 12 passed, 0 failed.

Next checkpoint: Ada is the registered language whose syntax requirement is still unimplemented. Batch 1 hosted VM qualification succeeded on `2f68ae716f1adbde880c1c036a60fa849c63272d`. `ios-simulator` had not executed when this batch was written. That queued job is not a pass.

## Batch 2 — staged intake, independent review, and script syntax evidence

Source for this batch is Batch 1 head `2f68ae716f1adbde880c1c036a60fa849c63272d`. Main is still `7f87f0f6b86e296ee27b47318ba222d063adc8e0`. This is not guest qualification, production readiness, or a release.

- `prepareSubmittedNodeExecution` copies one immutable staged submission into separate worker and reviewer workspaces and binds one execution request. Mismatched guest policy, a shared workspace, lost capacity, and cancellation do not publish that binding.
- `reviewSubmittedNodeExecution` sends that binding through the existing durable worker, `reviewNodeReport`, and execution journal. The caller supplies the two executors. This module does not boot a guest and does not add a customer upload route. A verified `FAILED` observation is retested once. A verified `PASSED` observation stays `NOT_ELIGIBLE` for that failure retest. Reviewer disagreement blocks the journal and does not schedule a retest. Capacity lost after provisioning pauses before either executor starts. `productionReady` and `deploymentAuthorized` stay false.
- The local review regression injects sealed reports. It is not a QEMU run. `backend/test/submission-vm-e2e.mjs` remains the guest path and was not executed: this host has no VM kernel or initrd.
- PHP and Ruby syntax acceptance requires the interpreter's own result text (`No syntax errors detected`, `Syntax OK`). Lua syntax acceptance requires exit 0 and no diagnostic text. Empty PHP or Ruby output is not `INTERPRETER_ACCEPTED`. Truncation and a nonzero exit stay rejected.

Local verification on Node v22.24.0:

- `node --test backend/test/submitted-review-workflow.test.js`: 5 passed, 0 failed.
- `node --test backend/test/scripting-language-frontends.test.js`: 7 passed, 1 skipped. The skipped test is the host PHP, Ruby, and Lua observation. Those binaries are not installed here. `TESTLAB_SCRIPT_INTERPRETERS` was not set.

Next checkpoint: continue the approved technology-intelligence and language-coverage batches that are still source work. Do not treat this review composition as the submission VM end-to-end fixture. Physical devices, a Docker daemon on a supported CLI path, Flutter, the protected-backup storage floor, and the Python VM toolchain remain external to this host.

## Batch 1 — execution verdicts, cancellation, and resource handling

Baseline main was `7f87f0f6b86e296ee27b47318ba222d063adc8e0`, tree `2fb11a9e50a1203855fca18368f3395fbf3de2d8`. The Batch 1 implementation commit is `ee33023d77812253ac575805aace3f64e77acd3d`. Live main matched the baseline and there were no open pull requests to reconcile. This is not production readiness, device qualification, or whole-system completion.

- Node Docker and VM observations now require the trusted TAP reporter. Process exit and the suite verdict stay distinct. Zero discovered cases, skip-only, and todo-only runs are `INCONCLUSIVE` even when Node exits 0. Truncated case evidence is `INFRASTRUCTURE_ERROR`. Missing, malformed, or inconsistent case evidence is `INCONCLUSIVE`. A nonzero exit with failing cases stays `FAILED`. Observations without `nodeSuite` still classify from the exit code, so historical reports remain readable and their checksums still validate. The Flutter report and comparison parsers accept `INCONCLUSIVE` without treating it as a pass.
- The Docker CLI is resolved only from `TESTLAB_DOCKER_BINARY` or the documented paths `/usr/bin/docker` and `/usr/local/bin/docker`. Callers and submitted projects cannot choose the binary. A missing or untrusted executable is `INFRASTRUCTURE_ERROR` and does not attempt container removal. `Docker cleanup unconfirmed` remains only when a launch may have started and scoped removal was not verified.
- Leased Android and iOS execution aborts on parent cancellation and on a lost lease heartbeat. Cleanup uses its own deadline and still runs after cancellation or lease loss. Late success is fenced and is not `COMMAND_SUCCEEDED` or reviewed evidence. The device stays quarantined unless the run was unfenced, the smoke observation succeeded, and cleanup was verified. A second lease is refused while the device is quarantined. There is no operator recovery API. The mobile worker aborts the running operation when its heartbeat is rejected.
- The Appium adapter counts response bytes before decoding, stops at 262144 bytes, and keeps transport, byte-limit, protocol, assertion, deadline, and cleanup outcomes distinct. A DELETE acknowledgement is only the observed session cleanup.
- TI-10 workspace removal accepts only a verified `ENOENT` for the expected path. Any other stat error is inconclusive and is not reported as cleanup. This remains a local disposable workspace fixture, not remote session isolation or quota enforcement.

Local verification on Node v22.24.0:

- Focused Batch 1 tests: 75 passed, 0 failed (`evidence`, `core`, `docker-lifecycle`, `bounded-process`, `appium-journey`, `remote-workspace-execution`, leased Android and iOS supervisors, `mobile-job-api`, `mobile-journey-execution-profile`, `android-worker`, `ios-coredevice-adapter`, `immutable-node-runner`, `vm-node-runner`).
- `cd backend && npm ci --ignore-scripts && npm test`: 857 passed, 45 skipped, 4 failed.
  - `backend/test/node-execution-review.test.js` and `backend/test/protected-backup.test.js`: `Insufficient backup/restore storage`. This host's `/dev/shm` is 64MB. Those tests were not changed in this batch.
  - `backend/test/vm-python-ast-runner.test.js`: `Unprivileged Linux x64 Python VM and pinned toolchain required`. The toolchain is not present here.
  - `backend/test/testkube-submission-api.test.js` failed once in the full local suite with `Unexpected end of JSON input` inside the fixture engine. The test closed a reserved port and then let the engine call `listen(0)`, so under port pressure the engine could occupy the API port and parse `GET /health` as an execution body. The fixture now starts the API with `PORT=0` and reads the bound address. Eight parallel local runs passed. The storage and Python VM failures above were not reproduced in hosted `backend-tests` or `isolated-python-ast-execution` on `f558d20245a889f27fcfd54062fa40b283755744`.
- `TESTLAB_TOKEN=$(openssl rand -hex 32) node backend/test/e2e.mjs`: the API classified `TESTLAB_DOCKER_BINARY=/tmp/docker` as an untrusted executable and an absent allowlisted path as `Docker executable unavailable`. Both had `cleanupVerified: false` and neither reason was cleanup uncertainty. The approved `examples/node-sample` container run was not executed: neither `/usr/bin/docker` nor `/usr/local/bin/docker` exists on this host, and the default probe returned the same unavailable infrastructure result. The positive `PASSED` assertion was not met.
- The Flutter SDK is not installed here. `flutter pub get`, `flutter analyze --no-fatal-infos`, and `flutter test` were not run. The Dart parser change is limited to accepting `INCONCLUSIVE` in `RunReportSnapshot` and `ReportComparison`, with a unit test in `frontend/test/dashboard_workflow_test.dart`.
- Hosted [testlab-ci](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52385053539) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/52385053379) succeeded on `f558d20245a889f27fcfd54062fa40b283755744`, including `docker-end-to-end`, `flutter-tests`, and `isolated-python-ast-execution`. `testlab-platform-builds` completed Linux and web/Android, then cancelled `ios-simulator` before any step ran. That cancelled job was rerun. This fixture correction is a later commit and does not yet have its own hosted result.

Batch 2 continues from this head in the section above. Physical devices, a Docker daemon on a supported CLI path, Flutter, and the protected-backup storage floor remain external to this host.

## Whole-system journal composition

- The operator-side reviewed capability registry enrolls existing execution profiles for one exact revision and supplies the canonical whole-system plan, component bindings and journal profiles. It preserves unmapped requirements, selects all matching registered tests, and refuses duplicate or stale enrollment and competing explicit plans. The real HTTP and SQLite whole-system fixture uses this registry for independently reproduced findings, restart and retest. The public local-runner capability catalog remains unchanged: enrollment is neither execution nor production availability. Additional profile enrollment, authenticated service/UI integration and product qualification remain open.

- The operator can run the approved AppForge traceability plan through a project-scoped journal. Registered Android and iOS profiles reuse signed mobile evidence and bind the reviewer challenge to the durable run ID. Resuming rechecks the sealed artifacts and source-to-build binding without initiating another device run. The offline two-platform fixture checks incomplete coverage, changed plan, stale evidence, missing provenance and receipt replay. Actual AppForge artifacts, topology and device qualification still require their approved acceptance runs.

- TI-01 through TI-03 now run through one operator-registered journal profile using the existing specification differential, mutation and verifier calibration classifiers. The fixture exercises reviewed success and findings, capacity, restart, incomplete observations, disagreement and receipt replay. Run `node --test backend/test/technology-intelligence-profile.test.js`. The independent product qualification requirement remains open.

- Corrected-revision comparison also covers the registered atomic increment fixture and signed supply-chain evidence policy. Each increment invariant is compared separately. Supply-chain comparison requires verified evidence for all three enrolled checks on both revisions. A reproduced scan finding with an incomplete SBOM still leaves comparison unresolved. The real Chromium fixture exercises independent retest of computed names and focus indicators. Use the five-adapter whole-system regression and the existing CI Chromium job for focused verification.

- Corrected-revision comparison now repeats independent review for registered property, recovery and accessibility contracts as well as HTTP and SQLite. The property contract is the enrolled seed and case budget, not the fixture digest. The recovery contract is the enrolled fault scenario. The accessibility contract is the declared journey. A changed contract, swapped receipt, capacity denial or reviewer disagreement leaves the property unresolved. Browser device execution, mobile journeys and fleet capacity remain outside this comparison. Run `node --test backend/test/whole-system-property-recovery.test.js`.

- The distributed HCIE coverage profile drives the existing supervised loopback worker and its independent review run through the same requirements journal. Its fixture exercises complete coverage, reproduced incompleteness, equal-count disagreement with different incomplete chunks, and a modified reduction leaf on resume. Keep private network and fleet capacity qualification under the existing HCIE acceptance gates.

- The VM qualification fixture now exercises interruption after the worker commits a signed result. Resume uses the same cycle and run ID, reviews the retained receipt and consumes no additional worker dispatch. The execution API and the operator workflow share the recovery step and retain separate accounting paths.

- The Z3-enabled fixture now uses the pinned model checker to enumerate bounded transition witnesses and validates each against a separately opened SQLite instance executing the exact staged schema and insert bytes. Incorrect projections and exhausted witness budgets return inconclusive. The formal catalog and whole-system report retain the independently reproduced projection identity and witness count.

- `compareWholeSystemRetest` now rechecks original and corrected HTTP and SQLite observations against their registered contract and journal evidence digests. The workflow fixture requires both reviewed findings to clear and exercises a swapped observation, capacity denial and reviewer disagreement. Property, recovery and accessibility contracts now use the same comparison. Mobile journeys and fleet capacity remain open.

- The workflow entry point is `runWholeSystemAssurance` in `backend/src/whole-system-assurance.js`. The operator supplies the registered trace plan, component mappings, project-scoped journal and capacity gate. Run `node --test backend/test/whole-system-workflow.test.js` for the HTTP and SQLite fixture. The backend CI Z3 step runs the additional signed formal evidence case with the pinned system library.
- The fixture admits distinct faulty and corrected submissions. It reopens the journal after a one-test budget, reuses reviewed evidence on that cycle, compares the corrected HTTP contract against the earlier finding, and leaves concurrent-writer coverage unresolved. The VM qualification fixture also dispatches the mixed JavaScript and TypeScript module check from the whole-system runner using independent QEMU worker and reviewer guests.
- The submitted script planner selects existing type-check profiles using the verified staged bytes and the approved adapter list. The distinct-account CI fixture executes reviewed passing and failing mixed-module type checks through the same journal. Additional language and environment registrations, broader implementation-to-model correspondence, TI classification-to-execution integration and product-specific qualification remain open.

## 2026-12-20 qualification

- [PR #323](https://github.com/Anselm04/TrillionAI-TestLab/pull/323) merged at `6c45accc94a02f2788e6d40838d5d18669673161`. Its head `378db74ddcc0c61d0c78ab51cc88a10ad8828fc9` passed [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50619979926) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50619979936). [Main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50620580133) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50620580145) succeeded on that merge. One registered read-only loopback route can be sampled in bounded concurrent rounds. The separate reviewer repeats the workload and must reproduce the p95 and contract findings. Sustained soak and production capacity remain open. This is not an owner product release.
- [PR #324](https://github.com/Anselm04/TrillionAI-TestLab/pull/324) merged at `226b516855fd013e194b626565398726f82fd9cb`. Its head `4b9abcdc99d371fd2f933292b438817a2343755b` passed [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50620614854) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50620614847), including separate-account replay in `go-syntax-parser`. [Main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50621221287) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50621221296) succeeded on `226b516855fd013e194b626565398726f82fd9cb`. The backend suite in the pull-request CI reported 747 passes, 32 skips and zero failures. Function literals are separate syntactic regions. A `LITERAL` edge does not inline the body. Each region lists its defer statements in LIFO source order, including a defer that is not on every path. Goto inside a literal still clears the graph. `semanticAnalysis` stays `NOT_IMPLEMENTED`. The decision stays `NOT_CERTIFICATION` and production readiness stays false. This is not an owner product release.
- Generation 1.0 remains open. Applicable language, formal, technology-intelligence and whole-system source work remains in the [engineering register](ENGINEERING_COMPLETION_REGISTER.md). Physical custody, production capacity and deployment acceptance remain in the [production acceptance register](DEFERRED_PRODUCTION_ACCEPTANCE_REGISTER.md).

## 2026-12-19 takeover checkpoint

- [PR #319](https://github.com/Anselm04/TrillionAI-TestLab/pull/319) merged at `32d00ec5726fc7ed6c714f1723fc1611a0ab27bf`. The exact pull-request head `22057922a7dd4e990222684ee06383305eec3d99` passed [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50425375499) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50425375550). Independent Go worker and reviewer accounts reproduced the lexical graph and the unsupported goto control.
- [PR #320](https://github.com/Anselm04/TrillionAI-TestLab/pull/320) merged at `417c1da71becc97b897174af9aab782fb15a1e16`. Its head `0e30fba7170497a4d1e31cb04ce33b55eaca189f` passed [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50425255869) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50425255718). The mixed HTTP and SQLite cycle verified tenant-scoped composite references, replay after journal reopen and reviewer disagreement.
- Generation 1.0 remains open. The consolidated original scope inventory, additional customer and platform workflows, evidence-backed account erasure, applicable language and formal coverage, and whole-system composition remain in the [engineering register](ENGINEERING_COMPLETION_REGISTER.md). Capacity, physical custody and deployment acceptance remain in the [production acceptance register](DEFERRED_PRODUCTION_ACCEPTANCE_REGISTER.md).

## Continued source engineering

- Go statement successors and package initialization, 19 December 2026. [PR #316](https://github.com/Anselm04/TrillionAI-TestLab/pull/316) merged at `1333807afef770adc4514d90ac12589d0bd8dda1`. [PR #317](https://github.com/Anselm04/TrillionAI-TestLab/pull/317) merged at `cefb8a96461bb9b6900d8b4328304cb1acb0d81d`. [Main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50410415045) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50410415004) succeeded on that combined revision. The control-flow mode records expression switches, type switches, select, range, channel sends, explicit fallthrough, and break or continue to a label on a for, range, switch, type switch or select. Defer, go, goto, labels on other statements, duplicate labels, function literals and type-switch fallthrough clear the graph. The separate package-initialization mode records source order for constants, initialized variables and package `init` functions. Values stay `NOT_EVALUATED` and imports stay `NOT_FOLLOWED`. `semanticAnalysis` stays `NOT_IMPLEMENTED`. The decision stays `NOT_CERTIFICATION` and production readiness stays false. This is not an owner product release.
- Whole-system receipts and HCIE phase measurements, 19 December 2026. [PR #314](https://github.com/Anselm04/TrillionAI-TestLab/pull/314) merged at `3b7089e56e7b8b0716fdc45dd148757522f36a4e`. [PR #315](https://github.com/Anselm04/TrillionAI-TestLab/pull/315) merged at `56a853455c448e3564da305b4ef2cecadd4f97c3`. [Main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50408161463) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50408161450) succeeded on `56a853455c448e3564da305b4ef2cecadd4f97c3`. A property can bind one formal catalog receipt and separate reviewed runtime reports for named tests. Swapping valid reports leaves those tests unverified. Property assurance stays `NOT_ASSURED`. The HCIE qualification harness records phase timing, throughput, a capacity pause and coordinator reopen. The approved production-scale targets remain open. This is not an owner product release.
- Python straight-line guest sample, 18 December 2026. Schema 1 of the existing local-definition worker is connected to the approved QEMU guest. A classified result is `BOUNDED_STRAIGHT_LINE_ONLY`, not reaching-definition analysis and not schema 2 syntactic control flow. An unsupported branch stays `UNMODELED_SCOPE` with reaching definitions `NOT_DECIDED`. Host Python is not started. `semanticAnalysis` stays `NOT_IMPLEMENTED`. The decision stays `NOT_CERTIFICATION` and production readiness stays false. Merged as [PR #299](https://github.com/Anselm04/TrillionAI-TestLab/pull/299) at `c93572c5b56e653057b237b2e7d34dd329f37632` after [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50269621304) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50269621226) succeeded. This is not an owner product release.
- Python lexical-scope guest sample, 18 December 2026. Merged as [PR #298](https://github.com/Anselm04/TrillionAI-TestLab/pull/298) at `d8c54ccf0cea7104352bec919053a498fbe48b8f` after [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50266814911) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50266814804) succeeded. The isolated worker and reviewer each boot the existing symbol-table worker in the approved QEMU guest. Host Python is not started. A module table line of 0 is the CPython starting line, not a binding. Compiler flags are not cross-file bindings, reaching definitions, or catalog semantic analysis. The recorded fixture row stays host-fixture evidence. The decision stays `NOT_CERTIFICATION` and production readiness stays false. This is not an owner product release.
- Python exception-syntax and same-scope guest samples, 18 December 2026. Merged as [PR #297](https://github.com/Anselm04/TrillionAI-TestLab/pull/297) at `d4a66b56b6d0d78c2e0cceaca3c245a88be58ac4` after [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50263791965) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50263791955) succeeded. The isolated worker and reviewer each boot the existing exception-syntax and same-scope workers in the approved QEMU guest. Host Python is not started. Exception-handler name overlap is not a catch decision and reachability stays `NOT_DECIDED`. Same-scope classification is not reaching-definition analysis. Catalog fixture rows for those workers stay host-fixture evidence. `semanticAnalysis` stays `NOT_IMPLEMENTED`. The decision stays `NOT_CERTIFICATION` and production readiness stays false. This is not an owner product release.
- Python bounded-flow guest sample, 18 December 2026. Merged as [PR #295](https://github.com/Anselm04/TrillionAI-TestLab/pull/295) at `dbdea5015ac6e776720ab2a345d74cf16660f53e` after [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50257441415) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50257441349) succeeded. The isolated worker and reviewer each boot the pinned bounded-flow analyzer in the approved QEMU guest. The AST worker command stays pinned separately. Host Python is not started. A followed import is rejected. A syntax error is an agreed failed observation. Bounded flow is not a syntax certificate, not type checking, not semantic analysis, not runtime verification and not formal verification. The decision stays `NOT_CERTIFICATION` and production readiness stays false. This is not an owner product release.
- Python guest sample assurance, 18 December 2026. The isolated worker and reviewer each boot the approved CPython 3.12.8 QEMU guest. The coordinator does not execute Python. Toolchain approval is verified from a separate public key. Guest cleanup, runtime UID/GID 1000 and the pinned toolchain hashes stay required. A syntax error is an agreed failed observation. References and imports stay unresolved. Type checking, semantic analysis, runtime verification and formal verification stay unperformed. The decision stays `NOT_CERTIFICATION` and production readiness stays false. Merged as [PR #294](https://github.com/Anselm04/TrillionAI-TestLab/pull/294) at `7b696ec38f5d0fdf41749691f7f65d111b2b3b3f` after [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50255369216) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50255369222) succeeded. This is not an owner product release.
- Submitted TypeScript type review, 18 December 2026. The isolated worker and reviewer can replay the existing TypeScript 6.0.3 submitted-set check, including a relative import that checks and a call that does not. Caller-bound specifiers stay inside the submitted set. JSX stays unsupported. The host filesystem is not read. Catalog semantic analysis stays `NOT_IMPLEMENTED`. The decision stays `NOT_CERTIFICATION`, source is not executed, and production readiness stays false. This is not an owner product release.
- Submitted Go type review, 18 December 2026. The isolated worker and reviewer can replay Go 1.27.5 `go/types` on one submitted module, including a cross-package signature that checks and a call that does not. An external import stays unresolved. Agreed type errors are a verified failed observation, not a pass. The decision stays `NOT_CERTIFICATION`. Catalog semantic analysis stays `NOT_IMPLEMENTED`. Source is not executed, build selection stays `NOT_EVALUATED`, and production readiness stays false. This is not an owner product release.
- Isolated sample assurance, 18 December 2026. The worker and reviewer are separate processes with distinct non-root UIDs and separate Ed25519 key files. The coordinator does not hold either private key. Go 1.27.5 single-file syntax and TypeScript 6.0.3 parse-only analysis can both use that path. A cancelled run stays blocked and is not replayed. Decisions remain `NOT_CERTIFICATION`, semantic analysis remains `NOT_IMPLEMENTED`, and production readiness remains false. This is not an owner product release.
- Go catalog reconciliation, 18 December 2026. `GET /languages` now reports Go 1.27.5 single-file parsing and submitted-module type checking as fixture-qualified from CI job `go-syntax-parser` run [50224154888](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/50224154888) on `821c33cdc6f53b6dbe664437da9dc102ed90bbdf`. Semantic analysis stays `NOT_IMPLEMENTED`. One immutable `sample.go` fixture can be registered, independently parsed, and signed as an internal release decision for that sample only (`NOT_CERTIFICATION`, source not executed, catalog run status `NOT_EXECUTED`). That decision is not an owner product release. Execution profiles stay empty. Production readiness stays false.
- Baseline `b072afa9be2497a7258e7b66e9c67b62d6ec0c8e` passed [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49511284987) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49511284878).
- [PR #280](https://github.com/Anselm04/TrillionAI-TestLab/pull/280) merged at `4d6b7750e176f49a86b5885ad5c71b544455eda4` after [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49514913859) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49514913828) passed. It adds cycle-bound requirements resume and removes the independent qualification dependency from source freeze while preserving release safeguards.
- [PR #281](https://github.com/Anselm04/TrillionAI-TestLab/pull/281) merged at `e59a2156f39b291c8156dbd8fc36fadb4d4995e8` after [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515261872) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515261797) passed. It checks order and multiplicity in read-only synthetic event projections.
- [PR #282](https://github.com/Anselm04/TrillionAI-TestLab/pull/282) merged at `6e0269b42786b2e1ef86f84259b3bf2a46178aa9` after [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515716799) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515716638) passed. It connects the finite model to real SQLite transitions and checks both negative controls with Z3.
- [PR #283](https://github.com/Anselm04/TrillionAI-TestLab/pull/283) shares the submitted TypeScript resolver and fixes false per-file verdicts under diagnostic truncation. All 77 focused TypeScript tests passed on Node 22.24.0. GitHub and merge evidence are linked from the PR.
- Generation 1.0 remains open. The original adapter and orchestration inventory, broader language support, further implementation-linked verification and whole-system composition still require source work. Independent qualification and production validation have separate status.

## 2026-12-15 resume checkpoint

- Baseline main `7fb5fddb4a55db0badc86e9bb552db5c50c9a596` passed [push CI 49268178194](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49268178194).
- The December 8 instructions below are historical. Main already contains the interrupted-recovery link, deletion intake, formal result inspection, and the regression for uncertain cancellation during partial cleanup. The newer completion register records the local retained custody export and provider account lifecycle admission.
- [PR #274](https://github.com/Anselm04/TrillionAI-TestLab/pull/274) carries the pending engineering from #270–#273 onto the baseline, including corrections for five direct fixture callers of tenant-bound admission. All 704 executed backend tests passed on Node 22.24.0 at `de24df8f326ec1153f3da5b5133eb50ca1b2c3b5`. A further 20 tests were skipped locally. See [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49506335326) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49506336071) for GitHub results.
- The next committed batch adds exact scalar checks and wires reviewed HTTP observations through the existing requirements coordinator. Loopback fixtures cover verified pass, verified failure and reviewer disagreement. Continue the original adapter and orchestration work against the remaining approved environments, then the open LANG, FV, TI and applicable SSA/AF-SA requirements. The original-scope inventory still needs completion.
- Keep independent qualification and live host, custody, provider and production validation in the deferred acceptance register. Retain the tester-only boundary for defect reporting and retest. The security authority repository is TrillionOS-Security. Generation 1.0 remains open.

### Integrated original-scope work

- PR #274 merged at `ea19cc8fd23cee61c8fdc0b96d672ca8dc83b03c` after both pull-request workflows succeeded. See [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507310767) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507311054) for the merged SHA.
- [PR #275](https://github.com/Anselm04/TrillionAI-TestLab/pull/275) merged at `c172397a3af33620029334ed3773f7678da3fd28`. Its scalar HTTP contract and traceability batch passed [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507255035) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507254998).
- [PR #276](https://github.com/Anselm04/TrillionAI-TestLab/pull/276) merged at `9b49949e81053e86cc678b26f3d5bf3118f9b7c1` after [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507746052) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507746081) passed. Unmetered execution admission creates the storage reservation and publishes ownership in one API-state transaction. The local suite passed 708 tests with 20 skips at `ce96e9672a79a9af0e34e77ad691caa9971736a1`.
- [PR #277](https://github.com/Anselm04/TrillionAI-TestLab/pull/277) merged at `a34c54d65352ab116f98baed6fd8df1e840d2e00` after [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508164244) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508164227) passed. Its registered read-only access cases used separate synthetic bearer values in the collector and reviewer fixtures.
- [PR #278](https://github.com/Anselm04/TrillionAI-TestLab/pull/278) merged at `2048533fb5cafdaece1b3e01cf414e99719fd505` after [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508976807) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508976831) passed. Both local SQLite fixture tests also passed on Node 22.24.0.
- The locally integrated revision `96f0207d687aa75a1b36e3948a8fd771a85e8767` passed 713 backend tests with 19 skips, including the real sandboxed Chromium 156.0.8078.79 fixture tests. [PR #279](https://github.com/Anselm04/TrillionAI-TestLab/pull/279) also enables the browser tests in GitHub CI. The first run passed the new reverse-focus case but blocked the existing forward case after about six seconds, so the next revision allows up to 15 seconds for the initial sandboxed browser handshake. All later individual command limits remain six seconds.

## Historical checkpoint

Status date: 2026-12-08. This file records what was actually run and where it lives. It is not acceptance of external custody or production recovery.

## Repository

- Repository: `Anselm04/TrillionAI-TestLab`
- Latest `main` before this change: `e42f32a6d7da2adde930b1bcf8e746511b593d93`
- Branch: `engineering/interrupted-recovery-linkage`
- Previous branch tip: `755029f2577ada6222ff258449f6be10eb9cbeb9`
- Engineering commit: `56874701a13ce4764f4e14f4f10e749395b544b7`
- Pull request: https://github.com/Anselm04/TrillionAI-TestLab/pull/143
- Merge: not confirmed yet. Do not treat this file as proof of a main merge.

## Completed in this unit

Interrupted recovery qualification now requires:

- A configured Ed25519 retention registry with key id, active/revoked status, and validity window.
- Rejection of unknown, revoked, expired, malformed, algorithm-substituted, ledger-signed, and self-carried policies.
- A simulated checkpoint-custody provider. The receipt must have been issued by that provider. A bare signature is not custody. Older receipts for the same tenant and run are stale or rolled back.
- Descriptor-bound SQLite reads, canonical paths, symlink refusal, in-process duplicate and concurrency refusal, and no activation, settlement, release, or deletion.

## Not completed

- No independently hosted custody service.
- No hardware or offline trust root. The registry lives in the calling process.
- Duplicate and concurrency guards reset when the process restarts.
- Account lifecycle PRs #139 and #142, and formal-report PR #141, are still open and not on `main`.
- LANG-01–LANG-50 are not started.

## Tests executed

Focused:

```
node --test backend/test/interrupted-recovery.test.js backend/test/interrupted-recovery-security.test.js
```

Result: 6 passed, 0 failed.

Broader:

```
cd backend && npm test
```

Result: 416 passed, 2 failed, 5 skipped. The two failures are `Insufficient backup/restore storage` in `backend/test/protected-backup.test.js` and `backend/test/node-execution-review.test.js`. This sandbox's `/dev/shm` is 64MB. The default SQLite snapshot budget is 128MB. `backend/src/protected-backup.js` was not modified. The last `testlab-ci` run on `main` (`47813261365`) succeeded.

Not executed: Flutter tests, Docker end-to-end, Testkube, and a second full-suite run after the storage failures.

## Security findings

- The previous check only compared retention and ledger key ids and reopened SQLite by path. Both are replaced.
- Simulated custody must not be described as external retention.
- A caller who can choose the registry and custody instances is the operator composition root. A public key on the policy is ignored and, if present, rejected.

## Files in this unit

- `backend/src/interrupted-recovery.js`
- `backend/test/interrupted-recovery.test.js`
- `backend/test/interrupted-recovery-security.test.js`
- `docs/ENGINEERING_COMPLETION_REGISTER.md`
- `docs/PROTECTED_BACKUPS.md`
- `docs/ENGINEERING_EXECUTION_CHECKPOINT.md`

## Next engineering task

Main `8b7e08cee3bec901b4ae9ce081d91f8839bd9c81` is the starting revision for the defensive-assurance and Dart subset batch. Do not repeat the signature-only TI-09 profile or the Vitest and measured-route batches already merged through PR #367.

`backend/src/security-defensive-controls.js` executes disposable rotation, supply-chain, bounded-memory and process-policy controls. `TI-09-DEFENSIVE` enrolls all five TI-09 domains in the existing technology-intelligence journal. The signature-only profile still leaves the other four domains missing. Bounded memory execution is not a sanitizer or a proof. Process-policy execution is not container, VM, device or cross-tenant isolation. External vulnerability databases, production key custody and paid providers stay out of scope.

`backend/src/dart-bounded-syntax.js` parses one bounded Dart function subset, records UTF-8 declaration ranges, and rejects imports rather than loading them. Catalog semantic analysis stays `NOT_IMPLEMENTED`. Zig remains the missing-parser control in the language requirement trace. Do not describe the Dart subset as the Dart language, a Dart analyzer, or execution.

Reference knowledge used for this batch, without copying those repositories into TestLab: the existing TestLab supply-chain envelope and sandbox policy; Node.js `node:crypto` Ed25519; the owner's Grype, OSV-Scanner and Trivy reference repositories for why a signed critical finding must stay a finding rather than a pass; the owner's OWASP ZAP reference only as a reminder that isolated security scenarios need an explicit policy boundary. No third-party source was vendored.

After the defensive-assurance batch, `executeLocalWorkspaceControls` and the `TI-10` profile execute a disposable local directory: bounded write, secret refusal, over-budget refusal, failed cleanup observed before deletion, and a wrong token. That is not a remote desktop, device farm, or hosted workspace.

After this batch is on main, continue with a real bounded parser for the next registered language whose syntax requirement is still `NOT_IMPLEMENTED`. Zig is the current missing-parser control. Do not mark a language parsed without an independent observed failure. TI-11 and TI-12 still classify supplied observations and still need executable profiles. Do not resume the historical account-retention branches listed below; those were superseded by later merged work.

## Resume commands

```
git fetch origin
git checkout engineering/interrupted-recovery-linkage
node --test backend/test/interrupted-recovery.test.js backend/test/interrupted-recovery-security.test.js
```

## Commercial sandbox journey recovery

The operator-enrolled commercial fixture now runs registration through
subscription cancellation in the durable execution journal. Independent
review opens a separate loopback fixture and reproduces the sanitized report.
Trusted fixture openers must provision separate backing state for the
collector and reviewer. Their transactions use distinct stable tokens.
Fixture requests use a direct HTTP agent independent of ambient proxy settings.
The report records expected fixture values, fixed issue codes and the
unexecuted suffix after a failure. The subscription response must explicitly
confirm sandbox payment. This scope is local fixture evidence. The AppForge
qualification and live provider acceptance keep their existing gates.

Run `node --test backend/test/commercial-sandbox-journey.test.js` on a host
with loopback access. The commercial profile, durable journal and HTTP
contract suites passed 25 tests with zero failures or skips in normal Node
test isolation. Review fixes cover independent transaction tokens, ambient
proxies, and HTTP protocol upgrades. The branch is
`engineering/recovered-commercial-sandbox` in
[PR #399](https://github.com/Anselm04/TrillionAI-TestLab/pull/399).
Rust signature-range recovery is on main through PR #398 at
`b3881328b1f53fbc328e44f02301730c90464809`. Next, enroll independently
reviewed fixtures for sign-out and prepaid balance continuity.

## Reviewed inventory and admission after PR #400

Main `065a5f787893f3dfe8d4526451ef8296d4334862` merged the 16-step
sandbox replay, VM review, mobile receipts, recovery, HCIE and TI work.
The [completion register](ENGINEERING_COMPLETION_REGISTER.md) links all
four successful PR workflows. On `engineering/reviewed-language-inventory`
through `3fe7651`, regenerate the revision-specific language trace with
`node scripts/testlab-language-trace.mjs`. It records 241 partial and
2,109 unassessed of 2,350 applicable cells. Repeat the mixed-source
fixture with independent reviewer and execution guests, then test a crash
at the metered allocation boundary and resource denial during HCIE review.
Neither a missing journal association nor an incomplete discovery report
supports a successful conclusion.

## Durable admission after PR #401

Main `f5b42d88c2ab9e8f01ff05843249709d984dca95` matches the PR #401
head. On `engineering/admission-recovery` the integrated code through
`96a7c1b` includes prepared admission recovery, aggregate credit checks,
separate database preflight, recent job references, Python discovery and
post-review HCIE capacity checks. Use Node 22 and the locked dependencies.
Reproduce the critical paths with
`cd backend && node --test test/execution-api.test.js test/execution-database-startup.test.js test/retention-inventory.test.js test/python-test-discovery.test.js`.
Run `flutter test` in frontend with Node available. The authoritative
trace has 242 partial and 2,108 unassessed cells. Inspect the exact head
and resulting main for the VM, CI, volume and platform workflows. Continue
with interrupted paired-store restore and independently reviewed Python
framework coverage at the boundaries in docs/PYTHON_AST_ADAPTER.md.

## Boot-bound review and paired restore after PR #402

Main `4be56708981ec05c485b4316099ccb666ab9b755` incorporates metered
recovery and recent jobs. Development branch `engineering/paired-recovery`
through `0e2484c` adds boot-bound reports, paired restore inspection,
local operator mobile controls and native Go discovery. Reproduce with
`cd backend && node --test test/prepared-restore.test.js test/node-execution-review.test.js test/mobile-queue-api.test.js`.
Check both independent VM roles on the new head, including the mixed
submission workflow, and confirm 243 partial and 2,107 unassessed cells
after merge. The next hardware gate is signed Android and iOS rack
qualification with dedicated worker and reviewer identities. A separate
software obligation is tenant-scoped mobile enrollment and authorization.
Keep the operator endpoint inaccessible to Identity customers.

## Managed enrollment after PR #403

Main `5569a27793a818d3325af454ac8fe6b3cc176069` matched the reviewed boot
and restore tree and passed 26 postmerge jobs. The
[register](ENGINEERING_COMPLETION_REGISTER.md) records the managed queue,
offline mobile custody checks, Flutter controls and recent history.
Keep the operator and Identity stores separate. Reproduce from the root
with the following commands on Node 22.

```sh
node --test backend/test/managed-mobile-*.test.js backend/test/rack-transport.test.js
node scripts/testlab-language-trace.mjs
```

Next run the Python guest replay against preserved HCIE source objects,
checking real declarations, negative source locations and rejection of a
reused report. Physical Android and iOS enrollment, live account and
recovery flows, production service separation and independent storage
custody still need direct evidence. Do not enable paid or public intake.

## Checkpoint for preserved semantic evidence and real clients

The integration tree `af49a32` includes the managed queue and the VM
poll interval correction. Reproduce the enrolled scope from the project
root with Node 22, Go 1.27.5, CPython 3.12.8 and Flutter 3.50.1.

```sh
(cd backend && npm ci && npm test)
(cd frontend && flutter pub get && flutter analyze --no-fatal-infos && flutter test)
node scripts/test-dashboard-mobile.mjs
node backend/test/python-semantic-source-e2e.mjs /absolute/path/to/python3.12
node scripts/testlab-language-trace.mjs
```

Check both VM jobs and the Flutter loopback step on the final head. The
trace must include both scoped LANG-21 projections and exactly 245 partial
and 2,105 unassessed cells. Further software work includes independently
binding Python import aliases to the correct file and scope across files,
then exercising incremental invalidation when the provider changes.
Signed mobile hardware, service custody and external acceptance remain
separate from these fixture checks.

## Subscription lifecycle fixture extension

The optional commercial sandbox journey v3 verifies full allowance exhaustion, denial of excess use, failed renewal without refill, successful renewal exactly once, duplicate settlement idempotency, and resumption of the same project and checkpoint. Both collector and independent reviewer run separate loopback fixtures; disagreement blocks qualification. Versions 1 and 2 remain supported. This is bounded synthetic evidence, not a live subscription integration or production acceptance. See `docs/COMMERCIAL_SANDBOX_JOURNEY.md`.

## Fixed C/C++ interface link evidence

A registered shared header, C provider and C++ caller are compiled, then
linked without libraries by the observed GNU linker. Both compilers and the
linker are pinned and checked again after the observation; exact input and
object bytes are checked. Three negative fixtures distinguish declaration
rejection from absent and mangled export failures. Signed independent fixture
reproduction checks the linked artifact, which is never executed. Runtime ABI,
arbitrary FFI, and general cross-language semantics remain open. The
systems-language CI job runs `backend/test/native-interface-link.test.js`.

## Source-linked signed formal evidence and historical fencing

Source-link assessment and registration now operate under one SQLite immediate
transaction. Historical source revisions and superseded model registrations
cannot invalidate or overwrite the current binding. A genuine changed
recorded source still invalidates prior results. The trusted coordinator can
use `assessVerified` to authenticate the current model/revision/tenant scope
with the existing separate formal worker and reviewer keys and retain a
signed counterexample as a counterexample. The legacy digest-only assessment
remains metadata comparison, not signature verification. Scope and trust keys
must be independently enrolled; source record authority remains outside this
library. Superseded registrations cannot be resurrected by a replay.

The actual finite credit model is evaluated using pinned Z3 and 48 concrete
SQLite transition witnesses in separate worker and reviewer fixture stores.
Signed evidence is current only for the enrolled source revision and is
invalidated after that source changes. This is bounded implementation-linked
witness evidence, not arbitrary source proof or release qualification. The
formal solver CI suite runs this integration alongside the existing credit
projection and mutation tests.

## Project-scoped reviewed multi-profile orchestration

Trusted operator enrollment may bind a reviewed registry and every registered
profile to a tenant and project. A scoped durable journal persists the same
binding at first creation, and refuses cross-tenant, cross-project, unscoped
reopening or silent conversion of an existing unscoped history. The whole-system
coordinator requires matching registry/journal scope and authenticated project
read and submit grants before dispatch or reuse. Its cycle digest includes that
scope, and formal catalog reads use the same authorized principal. Legacy
trusted unscoped fixture flows remain separate.

Actual independently reviewed HTTP and SQLite fixtures now run through this
scoped workflow and resume after journal reopen. Wrong tenant/project, missing
permission, local principal, wrong journal and direct-plan bypass are refused
before the first fixture execution. Missing requirements remain unresolved;
whole-system assurance and production readiness remain false. This is an
operator-enrolled execution boundary, not a public upload endpoint, production
billing mechanism, live authorization recheck service or qualified hosting.

## Multiple approved reviewed execution profiles

The existing protected Node VM execution catalog can expose distinct
operator-approved profiles for one project instead of silently choosing one.
Explicit profile selection requires the exact approval digest, and an ambiguous
legacy project-only request is refused. A profile with a tenant binding is
hidden from other tenants and cannot be dispatched against their ownership.
Metered explicit admissions durably bind request ID to the profile and
definition in the same SQLite hold transaction, check the binding during
prepared publication and dispatch, and reject a different profile using the
same request ID without a second hold. Legacy single-profile requests and
previous ledger rows remain supported. The Flutter catalog distinguishes
profiles within a project and keys pending retry IDs by exact selection.

The integration tests exercise wrong tenant, ambiguous project, missing or
swapped approval, conflicting request replay and simultaneous cross-profile
requests, exact settlement and restart. The HTTP API passes explicit profile
selection to the same protected runtime. This remains the fixed reviewed Node
VM adapter, not a new Python runtime, unauthenticated upload, or live payment
activation. Frontend changes require the existing pinned Flutter hosted suite.

## Reviewed CPython runtime fixture evidence

The existing pinned CPython guest runtime fixture now has a durable reviewed
profile that binds its immutable source, exact output/exit oracle and enrolled
guest/toolchain digests to each role's Ed25519 receipt. Each role independently
runs the registered fixture, checks the resulting sealed report, source
inventory, cleanup and execution boundary, and returns only output hashes,
status and report identity. The journal accepts a pass or an observed failure
only if separate role keys and distinct reports agree on exact observed
behavior. A different output with the same failed verdict, a changed checksum,
missing cleanup, altered signature or substituted scope blocks verification.

The existing hosted CPython guest test now boots separate disposable guests
for collector and reviewer for both correct and wrong output. These are
bounded local fixture replays; they do not enroll a public Python project
runner, qualify separate production host/key custody, establish general
semantics, or activate billing. Existing trace evidence remains intact and
the new runtime review references stay partial pending hosted qualification.

## Approved bounded multi-file CPython project test runner

The existing isolated Python guest now has a separate fixed `runtime-project`
mode. Enrollment binds the exact revision, sorted inventory of up to 32
approved Python files (64 KiB per file, 512 KiB total), declared `test_*`
unittest module and exact positive expected test count. Host staging builds a
private read-only ISO; the guest supervisor independently validates manifest,
file and directory inventory, exact byte digests and pinned toolchain before
running the fixed unprivileged harness. The harness imports the selected module
from the approved read-only project and runs standard-library unittest; it
cannot request arbitrary commands, package installation or a network. Existing
UID, VM, cleanup, resource and output limits are preserved.

The host rejects unexpected test counts, skipped/expected-failure-only results,
invalid output, inconsistent exit, cleanup, toolchain or inventory. Actual
assertion failures remain failed test outcomes. The signed reviewed runtime
profile now also verifies the project approval and canonical test summary,
requires distinct role signatures and reports, and refuses disagreement or
forged evidence. Actual positive/negative two-module project fixtures are
scheduled in the existing hosted VM qualification job, with independent guest
boots for each role; local tests also exercise the fixed unittest harness,
source mutation, unlisted inputs and host staging with a simulated VM receipt.
This is a bounded operator-approved standard-library project profile, not
arbitrary customer uploads, dependency ecosystems, production host/key custody,
semantic proof or live billing. Existing single-file fixture support remains.

## Scoped Python project VM evidence and signed guest meter

The approved Python project reviewed profile can now enroll a protected tenant
and project scope. This binds the definition and both role receipts to the
same scope and the existing guest millisecond budget, and allows the existing
scoped registry and durable whole-system coordinator to select it without
cross-project evidence reuse. Each role independently signs its measured guest
milliseconds (which need not be equal). The journal exposes a signed worker
and reviewer meter only after both signatures and exact test summaries agree;
out-of-budget or altered meters cannot verify. The scope and accounting
receipt are evidence only; no automatic customer charge or public execution
endpoint is enabled. Earlier unscoped fixture definitions and receipts remain
compatible. The hosted project VM fixture now goes through real scoped
registry/coordinator authorization and persistent journal verification for
both passing and failing suites.

## Protected, durable Python runtime worker and reviewer roles

The scoped approved Python project profile can now be executed through separate
protected worker and reviewer role services. Each owner-only configuration
loads immutable approved project request files, exact scope/inventory and a
signed guest toolchain approval; no source, command, arbitrary paths or meter
values arrive from the controller. Each role enforces a distinct non-root OS
identity, private signing key, dedicated state roots, capacity gate and
loopback-only authenticated credential. The existing bounded worker transport
retains its original Node endpoint and also supports a dedicated Python role
endpoint. The durable receipt journal returns a completed exact request
without running a second guest, refuses replaced context and never reruns an
interrupted/uncertain receipt. The controller still independently verifies
both signed receipts and meters; no customer charging/public route is enabled.

The hosted fixture provisions distinct worker, reviewer and controller UIDs,
checks private-key access denial, runs the actual approved two-module project
in two guest roles, verifies the scoped journal and signed meter, and reads
and replays exact recorded receipts without another VM. Ordinary protected
configuration retains the original 64 KiB limit; only the bounded, privately
owned approved source request reader can opt into the 1 MiB maximum.

The first hosted multi-file VM qualification blocked rather than returning a
verified result. A red/green regression identified umask-dependent staging
permissions: under the protected service's 077 umask, an intended 0444
source file became 0400, so guest uid 1000 could not reliably import it on
another service account. Project files and directories now have explicit
0444/0755 modes beneath the existing private host directory and read-only ISO.
The original fixture failure is not called qualified; the corrected hosted
pipeline also emits bounded synthetic-fixture-only diagnostics for any
supervisor refusal to identify any remaining issue. No customer bytes are
logged by the runtime service.

## Protected Python controller evidence recovery and exact output framing

Hosted qualification of the preceding Python project candidate produced a
specific `Python project test result inconsistency` diagnostic. A local
red/green regression reproduced it by using the actual fixed Python harness
output bytes: `print` emits a final LF. Both the host parser and signed project
receipt now bind the canonical summary including that exact LF, rather than
comparing to the no-newline synthetic test representation. Extra output and
malformed framing are still refused. The regression checks the actual local
Python harness bytes, and the corrected integrated VM candidate must qualify
before any merge.

The scoped controller runtime now persists verified signed Python project
bundles privately and atomically, refuses conflicting replacement, and can
recover the exact original result from both already-recorded role receipts
without launching another guest. The existing interrupted journal recovery
path verifies the recovered bundle before publishing the outcome. It extracts
only the independently signed, bounded worker guest meter as settlement
evidence; reviewer time remains separate and billing authorization is false.
The actual separated-account VM qualification now also exercises controller
bundle storage and recovery to a fresh empty bundle directory, without
starting a second VM. This is protected operator-scoped evidence/recovery
infrastructure, not an activated commercial API or production host release.

## Protected metered Python project admission and settlement

The existing execution admission coordinator can now operate a separately
configured, tenant/project-scoped reviewed Python controller runtime. The
runtime and durable journal scopes must match, all enrolled profiles must
belong to that exact tenant/project, and the protected caller needs explicit
project grants, profile selection, exact approval and managed metered queue
authorization. Scoped execution cannot downgrade to unmetered or generic
Node execution. Offers describe the actual fixed Python guest, not a Node
profile, and the protected completion response exposes signed Python evidence.

The existing SQLite entitlement, idempotent prepared reservation and usage
ledger handle only the independently authenticated worker guest milliseconds;
reviewer time is evidence, not double-charged. The controller verifies the
signed bundle again before settling; an unconfirmed result retains its hold
and can reconcile from recorded receipts without another guest. Local
fixtures cover approval, wrong tenant, no entitlement, scoped configuration,
exact charging, replay and interrupted recovery. The hosted separately
provisioned role fixture uses disposable synthetic credits and actual approved
guest results through this admission path. No production server config,
public endpoint, payment activation or external spend is changed.

## Optional protected Python controller API configuration

A separate `TESTLAB_PYTHON_EXECUTION_CONFIG` may opt in to the protected,
reviewed Python project runtime. It is mutually exclusive with the existing
Node configuration and requires managed Identity grants, session revocation,
persistent resources and execution credits. The controller enforces its own
non-root account, distinct loopback worker/reviewer credentials and pinned
public keys; no role private key is accepted. Only private operator-approved
project request files outside submitted-source, report and bundle roots may
be enrolled. The exact project scope is persisted to a distinct journal,
then the existing reviewed execution API and usage accounting are reused.
The Node setup remains unchanged and the isolated raw-run gate is retained.

Startup rejects conflicting runtime selection, missing protected Identity or
metering, shared endpoints/credentials, mismatched scope, unapproved source
path or inventory and unsafe roots. Local tests verify the configuration and
HTTP legacy regressions. The existing hosted separately provisioned Python
controller fixture uses this same protected configuration loader, actual
role replays and synthetic usage credits. No real environment variable,
production service, payment integration or public deployment is activated.

## Reviewed Python project catalog and evidence screen

The Flutter reviewed-job flow now accepts the distinct protected Python
catalog and validates its actual fixed QEMU guest resource/test limits and
mandatory credit hold. It retains the Node catalog behavior, exact per-profile
approval and retry IDs. Verified Python responses are decoded separately from
Node results: the displayed bounded test count and worker/reviewer guest meter
must agree with both signed role summaries, exact run/profile/revision/scope,
settlement evidence, and server-authenticated status. Substituted evidence,
signature identity, scope, count or charge fails closed; raw signatures/logs
are not exported. The widget test selects the actual Python offer, sends the
approved profile and request ID, and displays only the reviewed result. The
pinned hosted Flutter suite and platform builds qualify the change; no public
runtime config or payment activation is changed.
