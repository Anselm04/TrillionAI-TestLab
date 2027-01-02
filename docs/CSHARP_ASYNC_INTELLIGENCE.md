# Closed Roslyn Task intelligence

The pinned .NET 8.0.408 SDK and actual Roslyn semantic model identify the
framework Task and Task<T> types from the pinned reference assembly, direct
submitted static method targets and exact ASCII/UTF-8 source ranges.
The analysis classifies direct awaits, floating Task calls (including the
compiler's CS4014 warning), nonasync forwarding and straight-line local
storage followed by an await of the identical resolved symbol. Conditional
or unknown consumption remains partial. Actual compiler rejects bad
argument types and returning a Task as a scalar async result.

The existing trusted helper is built offline, not the submitted source.
Only the narrowly enrolled System.Threading.Tasks type namespace is
permitted; external member invocation, arbitrary imports, dynamic
projects/generators, source assembly emission and execution remain
unsupported. No runtime scheduling, arbitrary aliases or race-freedom
proof is claimed. LANG-11 advances to scoped partial for C# only.
