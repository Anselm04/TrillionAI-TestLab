# TypeScript syntax adapter — TypeScript 6.0.3

**Status: parse-only fixture qualification on backend run `48536226365`, commit `38dd39f17933abf738cb8f414da27295c4a6ee29`. Not a QEMU guest run, not type-checked, and not production-qualified.**

## Pin

- Package: `typescript@6.0.3` (Apache-2.0), the last stable JavaScript compiler API before the TypeScript 7 native rewrite
- Implementation: `node_modules/typescript/lib/typescript.js`
- SHA-256: `569177652966bd528c319171c7dd22860dbf72bde116cbc4f644f1d02bb12e39`
- Worker: `backend/tools/typescript-syntax-worker.mjs`
- Contract: `backend/src/typescript-syntax-adapter.js`

The module refuses to load if the installed compiler version or implementation digest differs. CI installs the lockfile with `npm ci --ignore-scripts`. No TypeScript result is accepted unless it carries this exact compiler pin.

## What it does

`createSourceFile` parses `.ts`, `.mts` and `.cts` as data. The worker does not call `createProgram`, the type checker, `transpile`, emit, or any evaluation of the submitted source. Extracted facts are top-level declaration names, syntactic import bindings, and module specifiers including unresolved dynamic imports. JSX and `.tsx` return `UNSUPPORTED`. A syntax error returns `FAILED` with no symbols.

This is not name resolution, type checking, control-flow analysis or semantic analysis. Those fields stay `NOT_IMPLEMENTED`. The catalog records parsing as `FIXTURE_QUALIFIED` only for backend job `backend-tests` run `48536226365` on `38dd39f17933abf738cb8f414da27295c4a6ee29`. Customer runs stay `NOT_EXECUTED`.

## Bounds

Source is limited to 1 MiB of valid UTF-8. Imports are limited to 500 and declarations to 2,000; exceeding either fails closed instead of returning a partial success. The adapter requires an absolute worker path and an executor result with exit code 0, verified cleanup, no timeout and no truncated output. Requested executor profile: Node `/usr/local/bin/node`, no network, read-only source, no secrets, 256 MiB, 10 CPU seconds, 10 second wall clock, 256 KiB output.
