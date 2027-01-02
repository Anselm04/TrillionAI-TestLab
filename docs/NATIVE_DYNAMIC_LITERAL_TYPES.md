# Native R, Elixir and Erlang scalar type observations

This extends the already existing native scope/bytecode intelligence, not a
new parser replacement.

- R: native parse token spans and the actual native AST's scalar
  `typeof` identify integer, double, logical and character literals.
  Exact source token and type-order agreement with the parsed function
  bodies is required. Existing native lexical and bytecode evidence and
  free-variable rejection are retained. No admitted body execution or
  general dynamic variable type inference.
- Elixir: actual quoted AST and BEAM abstract-code records independently
  agree on integer, float and boolean literal values/kinds; native parsed
  scalar declaration specs are separately attributed. Literal observations
  are matched by function owner and value/type to admitted source spans.
  Native zero-argument closed declarations allow literal evidence without
  evaluating function bodies. Specs are declarations, not enforced type
  checks; no general inferred dynamic type guarantee.
- Erlang: actual native parser literal locations identify integer, float
  and boolean atoms, with native Core constant values/kinds independently
  matching the admitted records. Actual declared scalar spec types and
  native parser/lint controls retained. No function invocation, arbitrary
  BEAM execution or general inferred type guarantee.

All three language scopes now record explicitly partial LANG-05 coverage;
LANG-06 and LANG-21 remain scoped. The existing governed independent
review fixtures for these languages now exercise every admitted literal
kind, with the exact source and compiler identities and separate
reviewer processes. This does not establish all runtime types or entire
language correctness.

Actual native qualification: 40 focused compiler/trace tests plus all three
expanded signed reviewer fixtures passed. Final integrated actual-toolchain
regression 1,498 passed, 78 gated, zero failures (1,576). Candidate strict
trace 870 partial, 77 missing, 1,403 unassessed, zero fully verified.
