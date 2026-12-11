import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {integrateLiteralConditions} from '../src/typescript-literal-integration.js';
import {integrateNumericLiteralConditions} from '../src/typescript-numeric-literal-integration.js';
import {summarizeSyntacticReachability} from '../src/typescript-syntactic-reachability.js';

test('marks the dead branch of if(0) without changing pinned reachability', () => {
  const source = [
    'export function choose(): number {',
    '  if (0) return 1;',
    '  return 2;',
    '}',
    '',
  ].join('\n');
  const pinned = summarizeSyntacticReachability(source, 'src/choose.ts');
  const booleanEdges = integrateLiteralConditions(source, 'src/choose.ts');
  const integrated = integrateNumericLiteralConditions(source, 'src/choose.ts');
  const again = summarizeSyntacticReachability(source, 'src/choose.ts');
  assert.equal(pinned.coverage.constantConditions, 'NOT_DECIDED');
  assert.deepEqual(pinned.unreachableNodes, again.unreachableNodes);
  assert.equal(booleanEdges.suppressedEdges.length, 0);
  assert.equal(booleanEdges.coverage.constantConditions, 'LITERAL_BOOLEAN_ON_SYNTACTIC_EDGES');
  assert.equal(integrated.executed, false);
  assert.equal(integrated.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(integrated.coverage.constantConditions, 'NUMERIC_LITERAL_ON_SYNTACTIC_EDGES');
  assert.equal(integrated.coverage.pinnedBooleanIntegration, 'NOT_MUTATED');
  assert.equal(integrated.coverage.booleans, 'NOT_DECIDED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(pinned.unreachableNodes.some(node => node.kind === 'return'), false);
  assert.equal(integrated.newlyUnreachable.filter(node => node.kind === 'return').length, 1);
  assert.ok(integrated.suppressedEdges.some(edge => edge.kind === 'then'));
});

test('keeps a boolean and an identifier undecided and drops a while(0) body', () => {
  const source = [
    'export function gate(value: number): number {',
    '  if (false) return 1;',
    '  if (value) return 2;',
    '  return 3;',
    '}',
    '',
  ].join('\n');
  const integrated = integrateNumericLiteralConditions(source, 'src/gate.ts');
  assert.equal(integrated.suppressedEdges.length, 0);
  assert.ok(integrated.undecidedConditions >= 2);
  const halted = integrateNumericLiteralConditions('export function skip(): number { while (0) return 1; return 2; }\n', 'src/skip.ts');
  assert.ok(halted.suppressedEdges.some(edge => edge.kind === 'loop'));
  assert.equal(halted.newlyUnreachable.filter(node => node.kind === 'return').length, 1);
  const jsx = integrateNumericLiteralConditions('export const view = 1;\n', 'src/view.tsx');
  assert.equal(jsx.status, 'UNSUPPORTED');
  assert.equal(jsx.executed, false);
});
