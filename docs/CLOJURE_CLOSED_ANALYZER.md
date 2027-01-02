# Native Clojure JVM analyzer scope and type intelligence

The enrolled Clojure tools.reader and JVM analyzer inspect a bounded
anonymous function and optional local let bindings. Exact source
coordinates from the actual indexing reader are tied to native analyzer
binding identities, including a local shadowing a same-named parameter.
Actual native primitive long tags, arithmetic resolution to
clojure.lang.Numbers, and function-method return tags are preserved.
Unstable analyzer stamp strings are not retained.

The classpath jars, JVM launcher and trusted projection are fingerprinted.
Reader evaluation is disabled; the admission grammar excludes custom
macros, interop, external forms, globals and unregistered calls. Native
unresolved-var diagnostics are retained at original source coordinates.
No admitted user function invocation, dynamic language-wide type guarantee
or production qualification is claimed.
