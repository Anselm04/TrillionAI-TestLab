# Fixed Rust ELF object provenance

The registered Rust compiler builds the exact immutable no-std fixture as
a Linux x86-64 relocatable ELF object, with debug line metadata and a
remapped private build path. It does not link or execute the object.
The bounded ELF parser checks the symbol table and its string-table
association, the two defined global function symbols and executable section
ranges, and the exact native direct-call relocation from the caller to
the callee. GNU readelf independently projects both function symbols,
the relocation and section-relative debug line sequences. The line
sequences must account for the expected fixed source function ranges.
Two private clean build directories reproduce exact object bytes and
projections. Source, toolchain and artifact pins are rechecked; a signed
sample reviewer independently repeats the observation.

Invalid section tables, out-of-range relocation offsets, incorrect relocation
type/symbol/addend and altered fixed fixtures cannot qualify. This is a
bounded, fixed-source observation, not a machine-code interpreter, general
compiler correctness, arbitrary source correspondence, a runtime execution
claim or intended-host qualification. LANG-26, LANG-27 and LANG-28 remain
partial for Rust.

The exact fixed Java, Python and Rust artifact adapters also have a
dedicated reviewed-static-artifact evidence kind. Whole-system check
registration accepts only those exact adapter IDs, modes and passing
statuses. Evidence is not credited to arbitrary runtime or security tests.
A later change to the enrolled reviewer or stored evidence retires the
earlier observation on the same declared check cycle. The durable
coordinator test demonstrates refusal after another component revokes the
first result; actual Java and Python separate-account paths are exercised
by the hosted role tests.
