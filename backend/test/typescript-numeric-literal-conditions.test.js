import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeLiteralConditions} from '../src/typescript-literal-conditions.js';
import {summarizeNumericLiteralConditions} from '../src/typescript-numeric-literal-conditions.js';
import {summarizeSyntacticReachability} from '../src/typescript-syntactic-reachability.js';

test('decides a zero condition without changing the boolean walk or reachability', () => {
  const source = [
    'export function choose(): number {',
    '  if (0) return 1;',
    '  else return 2;',
    '}',
    '',
  ].join('\n');
  const before = summarizeLiteralConditions(source, 'src/choose.ts');
  const result = summarizeNumericLiteralConditions(source, 'src/choose.ts');
  const after = summarizeLiteralConditions(source, 'src/choose.ts');
  assert.deepEqual(before.decisions, after.decisions);
  assert.equal(before.undecidedConditions, 1);
  assert.equal(before.coverage.constantConditions, 'LITERAL_BOOLEAN_ONLY');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.constantConditions, 'NUMERIC_LITERAL_ONLY');
  assert.equal(result.coverage.pinnedBooleanConditions, 'NOT_MUTATED');
  assert.equal(result.coverage.reachabilityGraph, 'NOT_MUTATED');
  assert.equal(result.coverage.booleans, 'NOT_DECIDED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.decisions.length, 1);
  assert.equal(result.decisions[0].kind, 'if');
  assert.equal(result.decisions[0].region, 'choose');
  assert.equal(result.decisions[0].basis, 'NUMERIC_LITERAL');
  assert.equal(result.decisions[0].value, false);
  assert.equal(result.decisions[0].thenReachable, false);
  assert.equal(result.decisions[0].elseReachable, true);
  const reachability = summarizeSyntacticReachability(source, 'src/choose.ts');
  assert.equal(reachability.coverage.constantConditions, 'NOT_DECIDED');
});

test('folds not and a signed literal and leaves booleans and identifiers undecided', () => {
  const source = [
    'export function gate(value: number): number {',
    '  if (!0) return 1;',
    '  if (value) return 2;',
    '  if (false) return 3;',
    '  while (1) return 4;',
    '  do { return 5; } while (0n);',
    '  return -1 ? 6 : 7;',
    '}',
    '',
  ].join('\n');
  const result = summarizeNumericLiteralConditions(source, 'src/gate.ts');
  assert.equal(result.undecidedConditions, 2);
  const folded = result.decisions.find(item => item.kind === 'if');
  const loop = result.decisions.find(item => item.kind === 'while');
  const repeated = result.decisions.find(item => item.kind === 'do');
  const choice = result.decisions.find(item => item.kind === 'conditional');
  assert.equal(folded.value, true);
  assert.equal(folded.thenReachable, true);
  assert.equal(loop.value, true);
  assert.equal(loop.bodyReachable, true);
  assert.equal(loop.exitReachable, false);
  assert.equal(repeated.bodyReachable, true);
  assert.equal(repeated.exitReachable, true);
  assert.equal(choice.value, true);
  assert.equal(choice.whenTrueReachable, true);
  assert.equal(choice.whenFalseReachable, false);
  assert.equal(result.coverage.identifiers, 'NOT_DECIDED');
  assert.equal(result.coverage.strings, 'NOT_DECIDED');
  assert.equal(result.executed, false);
});

test('accepts a separated non-zero literal and rejects a path outside the file', () => {
  const source = 'for (; 1_000;) { const kept = 1; }\n';
  const result = summarizeNumericLiteralConditions(source, 'src/count.ts');
  assert.equal(result.decisions[0].kind, 'for');
  assert.equal(result.decisions[0].region, '<module>');
  assert.equal(result.decisions[0].value, true);
  assert.equal(result.decisions[0].bodyReachable, true);
  assert.equal(result.decisions[0].exitReachable, false);
  assert.equal(summarizeNumericLiteralConditions('export const view = 0;\n', 'src/view.tsx').status, 'UNSUPPORTED');
  assert.throws(() => summarizeNumericLiteralConditions('export const value = 0;\n', '../escape.ts'));
});
