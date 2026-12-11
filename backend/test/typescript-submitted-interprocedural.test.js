import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedInterprocedural} from '../src/typescript-submitted-interprocedural.js';
import {summarizeSubmittedReturns} from '../src/typescript-submitted-returns.js';

test('composes bounded call and numeric-edge facts without catalog semantic analysis', () => {
  const files = [
    {path: 'src/lib.ts', source: 'export const box = { value: 1 };\nexport function read(value: number): number { return value; }\nexport function wrap(value: number): number { return read(value); }\n'},
    {
      path: 'src/app.ts',
      source: [
        'import { box, wrap } from "./lib";',
        'export function local(value: number): number { const copy = value; return copy; }',
        'export function use(value: number): number {',
        '  if (0) return box.value;',
        '  return wrap(value);',
        '}',
        'export function pass(value: number): number { return local(value); }',
        '',
      ].join('\n'),
    },
  ];
  const pinned = summarizeSubmittedReturns(files);
  const result = summarizeSubmittedInterprocedural(files);
  assert.equal(pinned.coverage.locals, 'NOT_MODELED');
  assert.equal(pinned.coverage.returnedCalls, 'NOT_FOLLOWED');
  assert.equal(pinned.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.interprocedural, 'BOUNDED_COMPOSITION');
  assert.equal(result.coverage.proof, 'NOT_A_PROOF');
  assert.equal(result.coverage.catalogSemanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'BOUNDED');
  assert.equal(result.parts.calls, 'RESOLVED');
  assert.equal(result.parts.localReturns, 'RESOLVED');
  assert.equal(result.parts.returnedCalls, 'RESOLVED');
  assert.equal(result.parts.objectFields, 'RESOLVED');
  assert.equal(result.parts.returns, 'UNRESOLVED_REMAINS');
  assert.ok(result.numeric.some(item => item.suppressedEdges > 0));
  assert.ok(result.counts.fieldReads >= 1);
  assert.ok(result.counts.returnedFlows >= 1);
});
