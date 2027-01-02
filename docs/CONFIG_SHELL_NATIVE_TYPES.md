# Shell, Dockerfile and Octave-compatible scoped type evidence

- **Shell:** actual Bash syntax checking with `-n` without starting the
  source, and actual ShellCheck static analysis of closed array, integer
  and scalar declarations/reference syntax. Native SC2178
  array-to-scalar assignment, SC2128 unindexed array expansion and
  SC2154 unresolved-reference diagnostics bind exact source ranges.
  Positive and negative controls, external commands refused. No
  arbitrary shell evaluation or full static type system.
- **Dockerfile:** actual pinned dockerfile-ast parsed instruction and
  argument spans anchor closed configuration domain checks for string
  ARG/ENV values, EXPOSE numeric ports/protocol, numeric USER/GID,
  absolute WORKDIR/VOLUME paths and STOPSIGNAL. Invalid domains are
  reported separately from unsupported syntax. Scratch-only, no
  image, daemon, context, build, shell or deployment action.
- **GNU Octave:** separate registered *trusted fixed* native interpreter
  fixture compares actual runtime classes and dimensions of six
  immutable scalar/vector values (double, int32, single, logical,
  character and a vector). The deliberately wrong oracle is rejected
  against the same independently observed values. This explicitly
  executes only repository-owned synthetic source; no customer
  execution or proprietary MATLAB qualification. Static function
  metadata is handled by the existing separate Octave parser profile.

Shell and Dockerfile are now enrolled in the existing private signed
static semantic fixture registry, taking it to 34 scopes, with native
independent replay and exact pin/source binding. The Octave type fixture
is not relabelled as static evidence. All three profiles advance a
previously missing LANG-05 cell to scoped partial, not full type
inference, certification or production readiness.

Qualification: actual ShellCheck 0.10.0 and GNU Octave 9.4.0, native
parser and independent reviewer controls passed. Integrated 1,505 passes,
78 gated, zero failures (1,583). Every one of the 47 registered language or
format IDs now has scoped partial LANG-05 type/semantic evidence; none is
fully qualified. Candidate strict trace 873 partial, 74 missing, 1,403
unassessed, zero fully verified.
