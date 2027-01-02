# Scoped Roslyn security API observations

TestLab's C# security adapter analyzes bounded ASCII C# 12 source using the
pinned .NET 8.0.408 Roslyn compiler and enrolled framework reference pack.
Only a repository-owned helper is compiled and executed. Submitted code is
parsed and semantically bound without emitting, loading or executing it,
without package resolution or customer-provided references. The helper is
built directly using csc with a private runtime configuration, avoiding
shared MSBuild/NuGet account state.

Native symbols from enrolled metadata are distinguished from same-named
local declarations and aliases. The closed catalog reports process targets,
shell process use, dynamic paths, weak/dynamic digest APIs, HTTP requests,
deserialization and assembly loading for human review. Exact ASCII source
spans and source/revision/compiler/helper identity are bound to the result.
Dynamic dispatch that cannot be resolved is blocked. The reviewer independently
repeats the observation, and malformed findings cannot be signed.

An observation is not a confirmed vulnerability or a guarantee of safety.
There is no general taint, dependency, interprocedural, dynamic execution,
data-flow or security proof. LANG-13 for C# remains partially implemented.
