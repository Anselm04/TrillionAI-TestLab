import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedCalls} from '../src/typescript-submitted-calls.js';
import {summarizeSubmittedMethodCalls} from '../src/typescript-submitted-method-calls.js';

test('resolves a call of a function field on a const object', () => {
  const files = [
    {path: 'src/lib.ts', source: 'export const box = { read: (value: number): number => value };\n'},
    {
      path: 'src/app.ts',
      source: [
        'import { box } from "./lib";',
        'export function use(value: number): number { return box.read(value); }',
        '',
      ].join('\n'),
    },
  ];
  const before = summarizeSubmittedCalls(files);
  const result = summarizeSubmittedMethodCalls(files);
  const after = summarizeSubmittedCalls(files);
  assert.deepEqual(before.directCalls, after.directCalls);
  assert.equal(before.directCalls[0].status, 'INDIRECT_NOT_MODELED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedCalls, 'NOT_MUTATED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.calls[0].status, 'RESOLVED');
  assert.equal(result.calls[0].toPath, 'src/lib.ts');
  assert.equal(result.calls[0].toFunction, 'box.read');
  assert.equal(result.calls[0].method, 'read');
});

test('does not follow a parameter receiver', () => {
  const result = summarizeSubmittedMethodCalls([{
    path: 'src/app.ts',
    source: 'export function use(box: { read(value: number): number }, value: number): number { return box.read(value); }\n',
  }]);
  assert.equal(result.calls[0].status, 'PARAMETER_RECEIVER');
  assert.equal(result.status, 'UNRESOLVED_REMAINS');
  assert.equal(result.executed, false);
  assert.throws(() => summarizeSubmittedMethodCalls([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});
