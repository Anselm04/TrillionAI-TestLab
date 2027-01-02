# Native GCC C and C++ memory analyzer

The actual enrolled GCC driver, language backend and assembler are bound
by content digest. The analyzer compiles a bounded closed single-file
C17/C++17 subset with the enrolled allocation and release declarations
and no imports, includes, preprocessor directives, arbitrary function
pointer calls or user compiler arguments. Object output is discarded and
never linked, loaded or executed.

Native GCC analyzer findings for allocation leak, double-free,
use-after-free and null dereference preserve exact byte source locations
and compiler event paths. Actual compiler errors, unclassified diagnostic
or analyzer complexity and no-findings outcomes remain separate. The
registered independently reviewed sample adapter binds source, revision,
compiler and result digest; known findings or incomplete outcomes do not
pass. Absence of a reported warning is not a memory-safety or vulnerability
absence proof. LANG-10 and LANG-13 move to scoped partial for C and C++
only; no generalized memory or security guarantee.
