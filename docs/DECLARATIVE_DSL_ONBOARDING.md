# Protected declarative custom dialect onboarding

LANG-41 now has a separate cross-cutting static adapter path. An owner
and distinct reviewer sign the exact dialect version, declared license
identifier, specification digest, tenant/project scope and canonical
bounded grammar. The grammar permits ordered named fields of identifier,
safe integer, boolean or quoted string types, requires a record ID,
rejects unknown grammar/callback/regex declarations and returns precise
line/column ranges from the supplied source. No syntax is executed and
external files are not resolved.

The protected SQLite registry validates the signed history, authority
keys, scope, contiguous generation, increasing version and exact grammar
digest on every operation. Exact retries are idempotent. Revocation
cannot be undone by reusing the same grammar under a different version
or specification label. The operator CLI reads an owner-private
configuration and refuses public config files. Current evidence covers
the fixed declarative record interpreter, not arbitrary custom grammars,
proprietary compiler integration, licensing verification or external key
custody. An externally anchored high-water mark is still required to
prove rollback resistance against replacement of the entire inactive
database with an older authentic snapshot.

The standard 47-language × 50-requirement matrix is unchanged by this
cross-cutting feature: no existing language cell is marked complete
because a new declarative format can be registered. No customer
execution, network service, settlement or production deployment.

## Native loaded compiler dependency identity

The same engineering batch extends the fixed C/C++ target-layout
toolchain identity beyond compiler/assembler files to its observed
dynamic loader closure. The actual registered system loader probe
reports each compiler driver, frontend and assembler's resolved
library path; the path and exact file digest are enrolled, then
rechecked before and after the fixed native target build. Random load
addresses are not identity fields. Unresolved libraries, unexpected
paths and duplicate names are refused. The kernel VDSO is recorded
but not file-pinned. This is a scoped observed closure, not complete
compiler integrity, system interpreter provenance, kernel trust,
headers/runtime/firmware qualification or supply-chain approval.

## Native HDL simulated cycle deadlines

Actual pinned Icarus Verilog, SystemVerilog and GHDL VHDL
compile/elaboration and simulation exercise a fixed two-request,
ten-cycle workload. Independent arrival/completion arithmetic matches
both completions at two cycles, and a deliberately delayed implementation
misses both declared two-cycle deadlines at three cycles. Each native
artifact is hashed before and after simulation, and fresh native
simulation reproduces exact cycle traces. A simulator's generated
artifact need not be byte-reproducible across process/address changes,
so no independent signed byte-reproducibility claim is made here.
The evidence exercises cycle scheduling only; it is not evidence of
physical timing closure, hardware deployment, real-time performance,
firmware or arbitrary submitted RTL. Scoped LANG-16/37 for these three
languages only.

## Calibration inventory across all registered languages

The existing benchmark contained thirteen detailed independent static
control corpora. It now also admits a separately identified, exact
current signed positive native fixture for each of the other 34
registered language IDs. The version digest binds all forty-seven
fixture definitions and expected labels. Every row identifies
multi-control versus positive-only scope, absent negative or unresolved
control classes, and missing language observations. Actual native
review receipts are independently revalidated before and after
aggregation. Reference retrieval can attach these narrow verified
fixtures without changing the meaning of the source citation.
No unobserved negative or unresolved control is counted as passed,
and no arbitrary semantic accuracy or production claim is made.

## Separate independently signed native rejection controls

Twenty-two previously positive-only language adapters now have their
own immutable enrolled negative fixture. These controls exercise native
type incompatibility, ownership violations, invalid language syntax,
unbound declarations or multiple drivers as applicable. The actual
compiler/parser diagnostic is required; ordinary infrastructure refusal
does not count as a successful rejection. Their profile and manifest
are distinct from the positive adapter, with separate review receipts.
Both may coexist in the same authority and project ledger.

The calibration API optionally accepts a separate negative run ID for
each enrolled language. Both exact current receipts must verify, both
are rechecked after aggregation, and revocation of the negative does
not revoke the independent positive adapter. A positive-only result
explicitly leaves negative/unresolved controls absent. The 13 original
multi-control corpora are preserved, 22 languages have separate
positive/negative review enrollment, and 12 still have positive-only
enrollment. This is benchmark coverage, not broad language accuracy
or arbitrary code qualification.

### Externally pinned checkpoint

A protected operator can obtain the exact current body, manifest digest,
generation, revocation state and signed-history digest with the
`checkpoint` CLI action. Once independently signed by both existing
authority keys and retained outside the inspected copy, the anchor
may be supplied to analysis. A restored old authentic registry copy
or stale checkpoint is refused when it disagrees with the supplied
current anchor. Actual separate inactive SQLite restoration and
tampered signature tests reproduce the behavior. If both the old
registry and old valid anchor are reused, local verification cannot
detect rollback; current independent custody is still an assumption.
Analysis without an external anchor is explicitly
LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED. No live custody service is created.

### Reviewed simulator traces without false byte reproducibility

Actual repeated Icarus/GHDL builds produced different artifact
digests, despite identical ten-cycle traces, so the independent
review path deliberately signs exact trace identity rather than
claiming binary byte equality. The reviewer independently
compiles and simulates the fixed source and retains its own artifact
digests, and signs the collector's digest list as explicitly recorded
metadata, not re-created bytes. The normalized source-bound trace and
both separate digest lists are bound to the exact reviewer receipt;
altering collector digest metadata or signature fails verification.
Current signed simulator evidence integrates with scoped whole-system
checks and becomes unresolved upon revocation. Nothing claims physical
hardware qualification or whole-system completion.

### Complete registered fixture control inventory

The remaining 12 positive-only language registrations now have actual
separate independently reviewed native controls. Clojure, CSS,
Dockerfile, HTML, Objective-C, shell, Terraform, Verilog and
WebAssembly have explicit rejection/diagnostic controls; Julia, R and
PowerShell have a distinct unresolved-binding class. Verilog native
syntax errors previously returned exit code six and were incorrectly
reported as unconfirmed: the collector now requires source-line
syntax/error diagnostics and recognizes the bounded compiler rejection
without mistaking a timeout/crash for a successful negative control.

All 47 registered language IDs therefore have an enrolled positive
control and at least one additional control. The original 13 richer
corpora, 31 separate rejection controls and three separate unresolved
controls are distinguished. Missing classes (especially independent
unresolved and negative cases) remain explicit in each measured
result, and a case is not counted without its current exact native
review receipt. The R fixture independently demonstrates that an
unresolved observation is not counted as a negative pass.
