import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeIntraFileControlFlow} from '../src/typescript-control-flow.js';

test('records both branches without executing either one', () => {
  const source = [
    'export function choose(value: number): number {',
    '  if (value < 0) {',
    '    throw new Error("executed");',
    '  } else {',
    '    return value;',
    '  }',
    '}',
    '',
  ].join('\n');
  const result = summarizeIntraFileControlFlow(source, 'src/choose.ts');
  assert.equal(result.executed, false);
  assert.equal(result.status, 'RECORDED');
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.controlFlow, 'SINGLE_FILE_STRUCTURE');
  assert.equal(result.coverage.reachability, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.dataFlow, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.deepEqual(result.branches.map(branch => branch.kind), ['if', 'throw', 'return']);
  assert.equal(result.branches[0].hasElse, true);
});

test('records loops, switches and try edges as structure only', () => {
  const source = [
    'export function scan(values: number[]): number {',
    '  let total = 0;',
    '  for (const value of values) {',
    '    switch (value) {',
    '      case 0: return total;',
    '      default: total += value;',
    '    }',
    '  }',
    '  try { return total; } catch { return 0; } finally { total = 0; }',
    '}',
    '',
  ].join('\n');
  const result = summarizeIntraFileControlFlow(source, 'src/scan.ts');
  assert.equal(result.executed, false);
  assert.equal(result.branches.filter(branch => branch.kind === 'loop').length, 1);
  assert.equal(result.branches.find(branch => branch.kind === 'switch').cases, 2);
  assert.equal(result.branches.find(branch => branch.kind === 'try').hasCatch, true);
  assert.equal(result.branches.find(branch => branch.kind === 'try').hasFinally, true);
  assert.equal(result.branches.filter(branch => branch.kind === 'return').length, 3);
});

test('rejects unsafe paths, JSX and syntax errors without reporting a graph', () => {
  const tsx = summarizeIntraFileControlFlow('export const value = 1;\n', 'src/view.tsx');
  assert.equal(tsx.status, 'UNSUPPORTED');
  assert.equal(tsx.branches.length, 0);
  const broken = summarizeIntraFileControlFlow('export function (\n', 'src/broken.ts');
  assert.equal(broken.status, 'FAILED');
  assert.equal(broken.branches.length, 0);
  assert.equal(broken.executed, false);
  assert.throws(() => summarizeIntraFileControlFlow('export const value = 1;\n', '../escape.ts'));
});
