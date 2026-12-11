import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedCalls} from '../src/typescript-submitted-calls.js';
import {summarizeSubmittedNestedCalls} from '../src/typescript-submitted-nested-calls.js';

test('resolves a direct call to a function nested in the caller', () => {
  const files = [{
    path: 'src/app.ts',
    source: [
      'export function outer(value: number): number {',
      '  function inner(value: number): number { return value; }',
      '  return inner(value);',
      '}',
      '',
    ].join('\n'),
  }];
  const before = summarizeSubmittedCalls(files);
  const result = summarizeSubmittedNestedCalls(files);
  const after = summarizeSubmittedCalls(files);
  assert.deepEqual(before.directCalls, after.directCalls);
  assert.equal(before.directCalls[0].status, 'NOT_RESOLVED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedCalls, 'NOT_MUTATED');
  assert.equal(result.coverage.topLevelCalls, 'LEFT_TO_PINNED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  assert.deepEqual(result.calls, [{
    fromPath: 'src/app.ts', fromFunction: 'outer', callee: 'inner', status: 'NESTED_RESOLVED',
    toPath: 'src/app.ts', toFunction: 'inner', depth: 1,
  }]);
});

test('does not follow a parameter or a method as a nested function', () => {
  const shadowed = summarizeSubmittedNestedCalls([{
    path: 'src/app.ts',
    source: [
      'export function outer(inner: (value: number) => number, value: number): number {',
      '  function inner(value: number): number { return value; }',
      '  return inner(value);',
      '}',
      '',
    ].join('\n'),
  }]);
  assert.equal(shadowed.calls[0].status, 'AMBIGUOUS');
  assert.equal(shadowed.status, 'UNRESOLVED_REMAINS');
  const method = summarizeSubmittedNestedCalls([{
    path: 'src/app.ts',
    source: 'export function outer(box: { read(value: number): number }, value: number): number { return box.read(value); }\n',
  }]);
  assert.deepEqual(method.calls, []);
  assert.equal(method.executed, false);
  assert.throws(() => summarizeSubmittedNestedCalls([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});
