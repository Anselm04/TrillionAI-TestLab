# Native Verilog/SystemVerilog packed-net semantic observations

The enrolled Icarus compiler elaborates closed generic scalar/packed-vector
module declarations with an explicit null target, without running a
simulation. The submitted source admits only a single fixture module,
bounded wire/logic ports and internal nets, same-width/signedness direct
buffer and addition assignments, and an acyclic reference graph.

Actual native netlist declarations verify name, direction, width and
signedness. Native signal pin identities and elaborated ADD/BUFFER links
must match all source assignments; unstable internal pointer IDs are not
retained. Exact ASCII source identifier ranges are attributed to verified
named net connectivity, not fabricated compiler positions. The driver,
preprocessor, native backend, null target and enrolled VPI artifacts are
fingerprinted.

Actual SystemVerilog multiple-driver rejection is distinguished from
unsupported source, unknown names and external mechanisms. No general
HDL support, hardware design qualification, deployment, synthesis,
simulation, physical verification or arbitrary customer execution.
