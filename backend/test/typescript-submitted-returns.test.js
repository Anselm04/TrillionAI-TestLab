import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedArguments} from '../src/typescript-submitted-arguments.js';
import {summarizeSubmittedCalls} from '../src/typescript-submitted-calls.js';
import {summarizeSubmittedReturns} from '../src/typescript-submitted-returns.js';

test('carries a bound parameter through an imported return', () => {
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
  const callsBefore = summarizeSubmittedCalls(files);
  const argumentsBefore = summarizeSubmittedArguments(files);
  const result = summarizeSubmittedReturns(files);
  assert.deepEqual(summarizeSubmittedCalls(files).directCalls, callsBefore.directCalls);
  assert.deepEqual(summarizeSubmittedArguments(files).flows, argumentsBefore.flows);
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedCalls, 'NOT_MUTATED');
  assert.equal(result.coverage.pinnedArguments, 'NOT_MUTATED');
  assert.equal(result.coverage.reachability, 'NOT_DECIDED');
  assert.equal(result.coverage.returnedCalls, 'NOT_FOLLOWED');
  assert.equal(result.coverage.locals, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  assert.deepEqual(result.flows, [{
    fromPath: 'src/app.ts', fromFunction: 'use', toPath: 'src/lib.ts', toFunction: 'read',
    status: 'PARAMETER_RETURN', parameter: 'value', literal: null,
    argument: 'value', argumentIndex: 0, valueStatus: 'INTRA_FILE',
  }]);
});

test('records an identical literal return from an expression-bodied arrow', () => {
  const result = summarizeSubmittedReturns([
    {
      path: 'src/app.ts',
      source: [
        'export const one = (): number => 1;',
        'export function use(): number {',
        '  return one();',
        '}',
        '',
      ].join('\n'),
    },
  ]);
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.executed, false);
  assert.deepEqual(result.flows, [{
    fromPath: 'src/app.ts', fromFunction: 'use', toPath: 'src/app.ts', toFunction: 'one',
    status: 'LITERAL_RETURN', parameter: null, literal: '1',
    argument: null, argumentIndex: null, valueStatus: null,
  }]);
});

test('does not invent a carried value for a literal argument, a local, or differing returns', () => {
  const literal = summarizeSubmittedReturns([
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport function use(): number { return read(1); }\n'},
    {path: 'src/lib.ts', source: 'export function read(value: number): number { return value; }\n'},
  ]);
  assert.equal(literal.flows[0].status, 'PARAMETER_RETURN');
  assert.equal(literal.flows[0].argument, null);
  assert.equal(literal.status, 'UNRESOLVED_REMAINS');
  const local = summarizeSubmittedReturns([
    {path: 'src/app.ts', source: 'export function use(value: number): number { const other = value; return read(value); }\nfunction read(value: number): number { return other; }\n'},
  ]);
  assert.equal(local.flows[0].status, 'LOCAL_NOT_MODELED');
  assert.equal(local.status, 'UNRESOLVED_REMAINS');
  const ambiguous = summarizeSubmittedReturns([
    {
      path: 'src/app.ts',
      source: [
        'export function use(value: number, other: number): number { return read(value, other); }',
        'export function read(value: number, other: number): number {',
        '  if (value) return value;',
        '  return other;',
        '}',
        '',
      ].join('\n'),
    },
  ]);
  assert.equal(ambiguous.flows[0].status, 'AMBIGUOUS');
  assert.equal(ambiguous.coverage.reachability, 'NOT_DECIDED');
  assert.equal(ambiguous.status, 'UNRESOLVED_REMAINS');
  assert.equal(ambiguous.executed, false);
});

test('keeps the same parameter across undecided branches and ignores a nested return', () => {
  const result = summarizeSubmittedReturns([
    {
      path: 'src/app.ts',
      source: [
        'export function use(value: number): number { return read(value); }',
        'export function read(value: number): number {',
        '  function inner(): number { return 1; }',
        '  if (value) return value;',
        '  return value;',
        '}',
        '',
      ].join('\n'),
    },
  ]);
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.flows[0].status, 'PARAMETER_RETURN');
  assert.equal(result.flows[0].parameter, 'value');
  assert.equal(result.flows[0].argument, 'value');
  assert.equal(result.coverage.reachability, 'NOT_DECIDED');
});

test('does not follow an indirect call or a path outside the submitted set', () => {
  const indirect = summarizeSubmittedReturns([
    {
      path: 'src/app.ts',
      source: 'export function use(box: { read(value: number): number }, value: number): number { return box.read(value); }\n',
    },
  ]);
  assert.equal(indirect.flows[0].status, 'NOT_FOLLOWED');
  assert.equal(indirect.status, 'UNRESOLVED_REMAINS');
  assert.equal(indirect.executed, false);
  assert.equal(indirect.coverage.jsx, 'UNSUPPORTED');
  const tsx = summarizeSubmittedReturns([{path: 'src/app.tsx', source: 'export const value = 1;\n'}]);
  assert.deepEqual(tsx.flows, []);
  assert.equal(tsx.coverage.jsx, 'UNSUPPORTED');
  assert.throws(() => summarizeSubmittedReturns([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});

test('a cross-file conditional return can fall through to undefined in the runtime fixture', () => {
  function maybe(flag) {
    if (flag) return 7;
  }
  function total(flag) {
    if (flag) return 7;
    else return 7;
  }
  assert.deepEqual([maybe(true), maybe(false), total(true), total(false)], [7, undefined, 7, 7]);
  const files = [
    {path: 'src/main.ts', source: 'import { maybe, total } from "./library";\nexport function call(flag: boolean) { return [maybe(flag), total(flag)]; }'},
    {path: 'src/library.ts', source: `export ${maybe.toString()}\nexport ${total.toString()}`},
  ];
  const result = summarizeSubmittedReturns(files);
  assert.deepEqual(result.flows.map(flow => [flow.toFunction, flow.status, flow.literal]), [
    ['maybe', 'AMBIGUOUS', null],
    ['total', 'LITERAL_RETURN', '7'],
  ]);
  assert.equal(result.coverage.reachability, 'NOT_DECIDED');
  assert.equal(result.executed, false);
});
