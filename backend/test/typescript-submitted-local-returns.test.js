import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedLocalReturns} from '../src/typescript-submitted-local-returns.js';
import {summarizeSubmittedReturns} from '../src/typescript-submitted-returns.js';

test('carries a const copy of a parameter through a direct call', () => {
  const files = [
    {
      path: 'src/app.ts',
      source: [
        'import { read } from "./lib";',
        'export function use(value: number): number { return read(value); }',
        '',
      ].join('\n'),
    },
    {
      path: 'src/lib.ts',
      source: [
        'export function read(value: number): number {',
        '  const copy = value;',
        '  return copy;',
        '}',
        '',
      ].join('\n'),
    },
  ];
  const before = summarizeSubmittedReturns(files);
  const result = summarizeSubmittedLocalReturns(files);
  const after = summarizeSubmittedReturns(files);
  assert.deepEqual(before.flows, after.flows);
  assert.equal(before.coverage.locals, 'NOT_MODELED');
  assert.equal(before.flows[0].status, 'LOCAL_NOT_MODELED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedReturns, 'NOT_MUTATED');
  assert.equal(result.coverage.reachability, 'NOT_DECIDED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.flows[0].status, 'PARAMETER_VIA_LOCAL');
  assert.equal(result.flows[0].local, 'copy');
  assert.equal(result.flows[0].parameter, 'value');
  assert.equal(result.flows[0].argument, 'value');
  assert.equal(result.flows[0].valueStatus, 'INTRA_FILE');
});

test('does not carry a let binding or a literal argument', () => {
  const mutable = summarizeSubmittedLocalReturns([
    {path: 'src/app.ts', source: 'export function use(value: number): number { return read(value); }\nfunction read(value: number): number { let copy = value; return copy; }\n'},
  ]);
  assert.equal(mutable.flows[0].status, 'LOCAL_NOT_MODELED');
  assert.equal(mutable.status, 'UNRESOLVED_REMAINS');
  const literal = summarizeSubmittedLocalReturns([
    {
      path: 'src/lib.ts',
      source: 'export function read(value: number): number { const copy = value; return copy; }\n',
    },
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport function use(): number { return read(1); }\n'},
  ]);
  assert.equal(literal.flows[0].status, 'PARAMETER_VIA_LOCAL');
  assert.equal(literal.flows[0].argument, null);
  assert.equal(literal.status, 'UNRESOLVED_REMAINS');
  assert.throws(() => summarizeSubmittedLocalReturns([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});
