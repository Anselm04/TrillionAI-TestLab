import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {integrateLiteralConditions} from '../src/typescript-literal-integration.js';
import {summarizeSyntacticReachability} from '../src/typescript-syntactic-reachability.js';

test('marks the dead branch of if(false) without changing pinned reachability', () => {
  const source = [
    'export function choose(): number {',
    '  if (false) return 1;',
    '  return 2;',
    '}',
    '',
  ].join('\n');
  const pinned = summarizeSyntacticReachability(source, 'src/choose.ts');
  const integrated = integrateLiteralConditions(source, 'src/choose.ts');
  const again = summarizeSyntacticReachability(source, 'src/choose.ts');
  assert.equal(pinned.coverage.constantConditions, 'NOT_DECIDED');
  assert.equal(again.coverage.constantConditions, 'NOT_DECIDED');
  assert.deepEqual(pinned.unreachableNodes, again.unreachableNodes);
  assert.equal(integrated.executed, false);
  assert.equal(integrated.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(integrated.coverage.pinnedConstantConditions, 'NOT_DECIDED');
  assert.equal(integrated.coverage.pinnedReachability, 'NOT_MUTATED');
  assert.equal(integrated.coverage.constantConditions, 'LITERAL_BOOLEAN_ON_SYNTACTIC_EDGES');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(pinned.unreachableNodes.some(node => node.kind === 'return'), false);
  const dead = integrated.newlyUnreachable.filter(node => node.kind === 'return');
  assert.equal(dead.length, 1);
  assert.ok(integrated.suppressedEdges.some(edge => edge.kind === 'then'));
});

test('keeps an identifier condition undecided and drops a while(false) body', () => {
  const open = [
    'export function gate(value: boolean): number {',
    '  if (value) return 1;',
    '  return 2;',
    '}',
    '',
  ].join('\n');
  const integrated = integrateLiteralConditions(open, 'src/gate.ts');
  assert.equal(integrated.suppressedEdges.length, 0);
  assert.equal(integrated.newlyUnreachable.length, 0);
  assert.ok(integrated.undecidedConditions >= 1);

  const halted = [
    'export function skip(): number {',
    '  while (false) return 1;',
    '  return 2;',
    '}',
    '',
  ].join('\n');
  const loop = integrateLiteralConditions(halted, 'src/skip.ts');
  assert.ok(loop.suppressedEdges.some(edge => edge.kind === 'loop'));
  assert.equal(loop.newlyUnreachable.filter(node => node.kind === 'return').length, 1);
  assert.equal(loop.coverage.abruptExits, 'NOT_DECIDED');
  const jsx = integrateLiteralConditions('export const view = 1;\n', 'src/view.tsx');
  assert.equal(jsx.status, 'UNSUPPORTED');
  assert.equal(jsx.executed, false);
});
