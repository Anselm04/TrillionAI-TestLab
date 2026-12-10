import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeLiteralConditions} from '../src/typescript-literal-conditions.js';
import {summarizeSyntacticReachability} from '../src/typescript-syntactic-reachability.js';

test('decides a literal boolean if without changing syntactic reachability', () => {
  const source = [
    'export function choose(): number {',
    '  if (false) return 1;',
    '  else return 2;',
    '}',
    '',
  ].join('\n');
  const result = summarizeLiteralConditions(source, 'src/choose.ts');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.constantConditions, 'LITERAL_BOOLEAN_ONLY');
  assert.equal(result.coverage.reachabilityGraph, 'NOT_MUTATED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.decisions.length, 1);
  assert.equal(result.decisions[0].kind, 'if');
  assert.equal(result.decisions[0].region, 'choose');
  assert.equal(result.decisions[0].value, false);
  assert.equal(result.decisions[0].thenReachable, false);
  assert.equal(result.decisions[0].elseReachable, true);

  const reachability = summarizeSyntacticReachability(source, 'src/choose.ts');
  assert.equal(reachability.coverage.constantConditions, 'NOT_DECIDED');
  assert.equal(reachability.unreachableNodes.some(node => node.kind === 'return'), false);
});

test('folds logical not on a boolean and leaves identifiers undecided', () => {
  const source = [
    'export function gate(value: boolean): number {',
    '  if (!false) return 1;',
    '  if (value) return 2;',
    '  while (true) return 3;',
    '  return 4;',
    '}',
    '',
  ].join('\n');
  const result = summarizeLiteralConditions(source, 'src/gate.ts');
  assert.equal(result.undecidedConditions, 1);
  const branch = result.decisions.find(item => item.kind === 'if');
  const loop = result.decisions.find(item => item.kind === 'while');
  assert.equal(branch.value, true);
  assert.equal(branch.thenReachable, true);
  assert.equal(branch.elseReachable, null);
  assert.equal(loop.value, true);
  assert.equal(loop.bodyReachable, true);
  assert.equal(loop.exitReachable, false);
  assert.equal(result.coverage.identifiers, 'NOT_DECIDED');
  assert.equal(result.coverage.abruptExits, 'NOT_DECIDED');
});

test('keeps a do-while body reachable when the literal condition is false', () => {
  const source = [
    'export function once(): number {',
    '  do { return 1; } while (false);',
    '}',
    'for (; false;) { const skipped = 1; }',
    '',
  ].join('\n');
  const result = summarizeLiteralConditions(source, 'src/once.ts');
  const loop = result.decisions.find(item => item.kind === 'do');
  const counted = result.decisions.find(item => item.kind === 'for');
  assert.equal(loop.region, 'once');
  assert.equal(loop.bodyReachable, true);
  assert.equal(loop.exitReachable, true);
  assert.equal(counted.region, '<module>');
  assert.equal(counted.bodyReachable, false);
  assert.equal(counted.exitReachable, true);
  assert.equal(summarizeLiteralConditions('export const view = 1;\n', 'src/view.tsx').status, 'UNSUPPORTED');
});
