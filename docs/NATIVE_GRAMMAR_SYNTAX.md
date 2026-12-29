# Native grammar syntax profiles

The syntax catalogue uses the pinned Tree-sitter core and language-pack parser bundle for 19 registered language IDs. Verilog and SystemVerilog share a grammar and have distinct fixtures. Terraform uses HCL grammar ranges. Vyper uses the official compiler's unannotated AST output.

Profiles accept bounded, immutable UTF-8 samples under an explicitly selected language and approved extension. Reports contain only syntax node kinds, fields, parent indexes and byte boundaries. Parsing errors, timeouts, malformed responses and budget exhaustion have separate outcomes. A budget or infrastructure failure cannot create a verified passing result.

Provision the toolchain outside submitted source with `bash backend/tools/tree-sitter-syntax/provision-linux.sh /absolute/unused/path`. Enrol canonical artifact paths and SHA-256 values in protected worker and reviewer configurations. Use adapter ID `grammar-syntax:<language-id>` and the options `binary` and `binarySha256`, plus `grammar` and `grammarSha256` for Tree-sitter. Keep the toolchain and its ancestors under operator control and deny write access to the worker, reviewer and submitted source. Native parsing of customer input requires the established worker isolation boundary.

Run `TESTLAB_GRAMMAR_TOOLCHAIN=/absolute/toolchain node backend/test/grammar-syntax-qualification.mjs` for the approved positive and negative corpus. The hosted job also exercises Julia and Vyper independently through separate worker and reviewer OS accounts. Grammar applicability and byte ranges are scoped to the observations. Language-version coverage, dialect exclusivity, semantic analysis, import resolution and runtime verification remain open.

The reviewed Vyper statement graph covers typed `for` loops whose iterator
is a syntactic `Call`, plus `break` and `continue` in the nearest such loop.
The projection leaves the callee and iterator values unresolved. The pinned Vyper
`0.4.3+commit.bff19ea2` binary matched SHA-256
`c986ec370f18d20ee8f8607b25c504c2795d73211662a05c3a1114a6320db0db` and confirmed
the nested `range` fixture's `For.body`, `For.iter`, and `For.target` fields
and leaf jump nodes. The fixture checks exhaustion, normal and explicit back
edges, and inner-loop break. A separately reviewed list iterator stays outside
the projection. Evidence stays partial and syntactic, with
iteration counts, expression flow, reaching definitions, and reachability
undecided. Submitted source is never executed by this profile.

## Upstream attribution

Toolchain provisioning verifies the release artifacts and retains the complete upstream grammar notices and the Tree-sitter and Vyper licences. The repository contains TestLab's adapter and qualification fixtures. Compiler and grammar libraries are provisioned from upstream.

| Grammar | Source revision | Licence |
|---|---|---|
| julia | [6a23d82eed30](https://github.com/tree-sitter-grammars/tree-sitter-julia/tree/6a23d82eed30a608be3092a3097f0cb9ea7c8ffb) | MIT |
| r | [58a22794466c](https://github.com/r-lib/tree-sitter-r/tree/58a22794466c0fc15b0d3b40531db751593721e8) | MIT |
| matlab | [057bdcc339a1](https://github.com/acristoffers/tree-sitter-matlab/tree/057bdcc339a102c17e6fe33573e098fa46ffd49e) | MIT |
| powershell | [65ea6919e816](https://github.com/airbus-cert/tree-sitter-powershell/tree/65ea6919e816a7ac142acec7ee72757f89db8439) | MIT |
| swift | [722a65a4e1d5](https://github.com/alex-pinkus/tree-sitter-swift/tree/722a65a4e1d504534a7dde2053cf6d98e746d9b3) | MIT |
| objc | [c89a953fe565](https://github.com/grammar-grove/tree-sitter-objc/tree/c89a953fe5652cce4a78e8a742ce3d5112708478) | MIT |
| haskell | [97288e585b0b](https://github.com/tree-sitter/tree-sitter-haskell/tree/97288e585b0bd44199720280d067fa35bacd81ff) | MIT |
| elixir | [8361af680e6a](https://github.com/elixir-lang/tree-sitter-elixir/tree/8361af680e6a25bd0cf2467f9134e452592fe841) | Apache-2.0 |
| erlang | [4719fbf419c5](https://github.com/WhatsApp/tree-sitter-erlang/tree/4719fbf419c55d2487899c4f44e50b61a1b3989d) | Apache-2.0 |
| ocaml | [a1c562e73ab7](https://github.com/tree-sitter/tree-sitter-ocaml/tree/a1c562e73ab787dcc69fdc2e5510c53bbce5364f) | MIT |
| fsharp | [2e040feeae10](https://github.com/ionide/tree-sitter-fsharp/tree/2e040feeae1044d9b763b592d83f829de5b4ec82) | MIT |
| clojure | [e05be31cb7e6](https://github.com/grammar-grove/tree-sitter-clojure/tree/e05be31cb7e649472cc4c8fc220d09f76c2749d2) | MIT |
| hcl | [818b49f7f0cf](https://github.com/grammar-grove/tree-sitter-hcl/tree/818b49f7f0cf8a28aed63f640a682a688eae3947) | Apache-2.0 AND MIT |
| solidity | [048fe686cb1f](https://github.com/JoranHonig/tree-sitter-solidity/tree/048fe686cb1fde267243739b8bdbec8fc3a55272) | MIT |
| fortran | [d05165a6f0bd](https://github.com/stadelmanma/tree-sitter-fortran/tree/d05165a6f0bd044ba1f89865927a752dd5168e66) | MIT |
| cobol | [6f1a60ad52b5](https://github.com/nolanlwin/tree-sitter-cobol/tree/6f1a60ad52b52ccb5e794985454c6743531f17d7) | MIT |
| verilog | [b3b7f207a840](https://github.com/grammar-grove/tree-sitter-verilog/tree/b3b7f207a840715619f24bbb25cdf10adbffcf30) | MIT |
| vhdl | [2c1f70a3d2fd](https://github.com/jpt13653903/tree-sitter-vhdl/tree/2c1f70a3d2fdfb5828fb87d11df58822a1d642bd) | MIT |

Tree-sitter core is MIT licensed. Vyper 0.4.3 is Apache-2.0 licensed. Verify the toolchain notices before redistributing any provisioned binary. [Tree-sitter 0.26.9](https://github.com/tree-sitter/tree-sitter/releases/tag/v0.26.9) · [Grammar bundle and notices](https://github.com/xberg-io/tree-sitter-language-pack/releases/tag/v2.3.0) · [Vyper 0.4.3](https://github.com/vyperlang/vyper/releases/tag/v0.4.3)
