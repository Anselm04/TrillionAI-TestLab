import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedArguments} from '../src/typescript-submitted-arguments.js';
import {summarizeSubmittedCalls} from '../src/typescript-submitted-calls.js';

test('binds an identifier argument to the imported parameter', () => {
  const files = [
    {
      path: 'src/app.ts',
      source: [
        'import { read } from "./lib";',
        'export function use(value: number): number {',
        '  return read(value);',
        '}',
        '',
      ].join('\n'),
    },
    {path: 'src/lib.ts', source: 'export function read(value: number): number { return value; }\n'},
  ];
  const before = summarizeSubmittedCalls(files);
  const result = summarizeSubmittedArguments(files);
  const after = summarizeSubmittedCalls(files);
  assert.deepEqual(before.directCalls, after.directCalls);
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedCalls, 'NOT_MUTATED');
  assert.equal(result.coverage.expressions, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  assert.deepEqual(result.flows, [{
    fromPath: 'src/app.ts', toPath: 'src/lib.ts', toFunction: 'read', argumentIndex: 0,
    argument: 'value', parameter: 'value', status: 'BOUND', valueStatus: 'INTRA_FILE',
  }]);
});

test('does not invent a binding for a literal or the wrong arity', () => {
  const literal = summarizeSubmittedArguments([
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport function use(): number { return read(1); }\n'},
    {path: 'src/lib.ts', source: 'export function read(value: number): number { return value; }\n'},
  ]);
  assert.equal(literal.flows[0].status, 'EXPRESSION_NOT_MODELED');
  assert.equal(literal.status, 'UNRESOLVED_REMAINS');
  const mismatch = summarizeSubmittedArguments([
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport function use(value: number): number { return read(value, value); }\n'},
    {path: 'src/lib.ts', source: 'export function read(value: number): number { return value; }\n'},
  ]);
  assert.ok(mismatch.flows.some(flow => flow.status === 'ARITY_MISMATCH'));
  assert.equal(mismatch.executed, false);
});
