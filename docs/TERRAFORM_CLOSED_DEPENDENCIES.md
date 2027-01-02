# Native provider-free Terraform dependency intelligence

The enrolled Terraform 1.13.5 binary validates a bounded submitted
configuration consisting only of declared numeric variables, scalar
local expressions, and output references. Native graph -type=plan
observations establish the exact named variable/local/output dependency
edges; every edge is matched to its physical source token range.
The native provider-free plan JSON demonstrates output reference and
numeric value/type agreement. Native variable-default errors remain
separate from unknown references, local cycles, unsupported syntax
and uncertain observations.

The admission grammar excludes resources, modules, data sources,
providers, file functions, backend configuration, external references,
and arbitrary execution. The isolated temporary invocation disables
checkpoint and captures only bounded native artifacts. No init, apply,
provider installation, cloud credential, infrastructure operation,
deployment authorization or general Terraform proof.
