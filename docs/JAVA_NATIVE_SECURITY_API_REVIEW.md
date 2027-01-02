# Java native JDK security API review

The enrolled JDK 21 compiler attributes exact methods and constructors
from a bounded immutable single-file source. External application
classpath, sourcepath, annotation processing and submitted source
emission or execution are disabled. The trusted helper is loaded by
the pinned JDK; it parses and type-checks the submitted source without
running it. Unsupported external imports, source Unicode escapes,
annotations, type errors or unconfirmed diagnostics remain blocked.

The scoped rule profile records actual JDK-bound review surfaces:
dynamic Runtime command strings and ProcessBuilder executable/shell
arguments; dynamic JDBC statement or prepared-query text; dynamic
file paths; weak, dynamic or unspecified digest/cipher settings;
deserialization API and outbound connection usage; and indirect
enrolled API method references. Constant literal paths and parameterized
static SQL are distinguished only within these narrow rules. Native
type attribution distinguishes user-defined methods with similar names
from JDK APIs. Each finding retains exact original ASCII source byte
ranges, rule and qualified API; no raw parameter values are exported.
An empty finding set is not a vulnerability-free certification.

Actual native positive, negative, shadowing, type-error and signed
independent sample controls are exercised. No submitted source is
executed. The separate OS-account hosted sample is prepared; it
requires exact hosted qualification. LANG-13 stays partial only for
this specific demonstrated Java source-security profile.
