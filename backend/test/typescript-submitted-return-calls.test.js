import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedReturnCalls} from '../src/typescript-submitted-return-calls.js';
import {summarizeSubmittedReturns} from '../src/typescript-submitted-returns.js';

test('follows a returned direct call to the parameter it passes through', () => {
  const files = [
    {
      path: 'src/app.ts',
      source: [
        'import { wrap } from "./lib";',
        'export function use(value: number): number { return wrap(value); }',
        '',
      ].join('\n'),
    },
    {
      path: 'src/lib.ts',
      source: [
        'export function read(value: number): number { return value; }',
        'export function wrap(value: number): number { return read(value); }',
        '',
      ].join('\n'),
    },
  ];
  const before = summarizeSubmittedReturns(files);
  const result = summarizeSubmittedReturnCalls(files);
  const after = summarizeSubmittedReturns(files);
  assert.deepEqual(before.flows, after.flows);
  assert.equal(before.coverage.returnedCalls, 'NOT_FOLLOWED');
  assert.equal(before.flows.find(flow => flow.toFunction === 'wrap').status, 'EXPRESSION_NOT_MODELED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedReturns, 'NOT_MUTATED');
  assert.equal(result.coverage.depth, 8);
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  const carried = result.flows.find(flow => flow.toFunction === 'wrap');
  assert.equal(carried.status, 'RETURNED_CALL');
  assert.equal(carried.parameter, 'value');
  assert.equal(carried.argument, 'value');
  assert.equal(carried.valueStatus, 'INTRA_FILE');
  assert.equal(carried.hops[0].name, 'read');
});

test('stops on a cycle and does not invent a value for a literal argument', () => {
  const cycle = summarizeSubmittedReturnCalls([{
    path: 'src/app.ts',
    source: [
      'export function left(value: number): number { return right(value); }',
      'export function right(value: number): number { return left(value); }',
      'export function use(value: number): number { return left(value); }',
      '',
    ].join('\n'),
  }]);
  assert.ok(cycle.flows.some(flow => flow.status === 'CYCLE'));
  assert.equal(cycle.status, 'UNRESOLVED_REMAINS');
  const literal = summarizeSubmittedReturnCalls([
    {path: 'src/lib.ts', source: 'export function read(value: number): number { return value; }\nexport function wrap(value: number): number { return read(value); }\n'},
    {path: 'src/app.ts', source: 'import { wrap } from "./lib";\nexport function use(): number { return wrap(1); }\n'},
  ]);
  assert.equal(literal.flows.find(flow => flow.toFunction === 'wrap').argument, null);
  assert.equal(literal.status, 'UNRESOLVED_REMAINS');
  assert.equal(literal.executed, false);
  assert.throws(() => summarizeSubmittedReturnCalls([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});
