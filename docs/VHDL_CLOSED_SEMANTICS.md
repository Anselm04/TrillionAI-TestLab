# Native GHDL scalar semantic observations

Use the enrolled GHDL mcode compiler in file-to-XML semantic-analysis
mode. A bounded ASCII submitted fixture admits only closed generic scalar
entity ports, non-recursive pure scalar functions and simple concurrent
assignments. Actual compiler symbol identities bind declarations, parameter
and return types, name references and direct call arguments to precise
physical source ranges. Native type-error diagnostics are retained.

The XML projector checks the actual compiler output for known node types,
bounded artifact size, source identity and declaration/reference edges.
The compiler, standard library, projection script and Python executable
are fingerprinted. Unknown symbols, external dependencies, process
execution and unsupported shapes fail closed. No simulation, synthesis,
customer execution or generalized hardware proof is authorized.
