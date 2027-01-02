# Native GnuCOBOL type and cross-reference intelligence

The actual enrolled GnuCOBOL compiler syntax-checks a bounded closed
free-format working-storage and procedure subset, emitting only its
symbol and cross-reference listing. Compiler data category, physical
storage width, PICTURE, entry/paragraph labels and read/write source-line
references are retained. Every listing source line is checked against the
exact submitted bytes; native read/write role and line are matched to the
closed source token range rather than inventing compiler columns.

Native numeric-versus-alphanumeric computation errors are retained;
unregistered calls, COPY/includes, external sources, ambiguous or
mismatched listings cannot produce observations. The compiler and runtime
library and compiler configuration manifest are pinned. No object,
program or submitted source is executed. No generalized COBOL type,
dataflow, I/O or runtime proof. LANG-05 and LANG-06 move from missing to
scoped partial for COBOL; structured reporting scope broadens.

GnuCOBOL 3.1 (Ubuntu 24.04) uses /etc/gnucobol, always prints
page timestamps, and does not mark COMPUTE destinations as modified.
The version-specific reader excludes volatile page headers from the
listing digest and explicitly reports native role UNSPECIFIED for those
targets; the WRITE role is derived only from the admitted source syntax.
The entry label points to PROCEDURE DIVISION on 3.1. These distinctions
are tested against both actual 3.1.2 and 3.2.0 compiler artifacts.
