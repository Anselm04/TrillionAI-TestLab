import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {createTypeScriptReachabilityAdapter} from '../src/typescript-syntactic-reachability-adapter.js';
import {summarizeSyntacticReachability} from '../src/typescript-syntactic-reachability.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from '../src/typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const workerPath = '/opt/testlab/typescript-syntactic-reachability-worker.mjs';

function region(result, name) {
  return result.regions.find(item => item.name === name);
}
function dead(result, kind) {
  return result.unreachableNodes.filter(node => node.kind === kind);
}

test('statements after a return are unreachable and constant conditions stay undecided', () => {
  const source = [
    'export function stop(value: number): number {',
    '  return value;',
    '  value = 1;',
    '}',
    '',
  ].join('\n');
  const result = summarizeSyntacticReachability(source, 'src/stop.ts');
  assert.equal(result.executed, false);
  assert.equal(result.status, 'STRUCTURED');
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.reachability, 'SYNTACTIC_FROM_REGION_ENTRY');
  assert.equal(result.coverage.constantConditions, 'NOT_DECIDED');
  assert.equal(result.coverage.dataFlow, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  const body = region(result, 'stop');
  const returned = result.nodes.find(node => node.kind === 'return');
  const assignment = result.nodes.find(node => node.kind === 'statement');
  assert.ok(body.reachableNodeIds.includes(returned.id));
  assert.equal(body.reachableNodeIds.includes(assignment.id), false);
  assert.ok(dead(result, 'statement').some(node => node.id === assignment.id && node.startByte > returned.startByte));

  const undecided = [
    'export function always(): number {',
    '  if (false) return 1;',
    '  return 2;',
    '}',
    '',
  ].join('\n');
  const both = summarizeSyntacticReachability(undecided, 'src/always.ts');
  const returns = both.nodes.filter(node => node.kind === 'return');
  assert.equal(returns.length, 2);
  assert.equal(both.unreachableNodes.some(node => node.kind === 'return'), false);
  assert.equal(both.coverage.constantConditions, 'NOT_DECIDED');
});

test('a trailing statement after both branches return is unreachable, including through finally', () => {
  const source = [
    'export function choose(value: number): number {',
    '  if (value < 0) return 0;',
    '  else return 1;',
    '  return value;',
    '}',
    '',
  ].join('\n');
  const result = summarizeSyntacticReachability(source, 'src/choose.ts');
  const returns = result.nodes.filter(node => node.kind === 'return');
  assert.equal(returns.length, 3);
  const trailing = returns.reduce((later, node) => node.startByte > later.startByte ? node : later);
  assert.equal(result.unreachableNodes.some(node => node.id === trailing.id), true);
  assert.equal(result.unreachableNodes.filter(node => node.kind === 'return').length, 1);
  const body = region(result, 'choose');
  assert.equal(returns.filter(node => body.reachableNodeIds.includes(node.id)).length, 2);

  const leaving = [
    'export function leave(value: number): number {',
    '  try {',
    '    if (value < 0) return 0;',
    '    else return 1;',
    '  } finally {',
    '    value = 2;',
    '  }',
    '  return value;',
    '}',
    '',
  ].join('\n');
  const left = summarizeSyntacticReachability(leaving, 'src/leave.ts');
  assert.equal(left.executed, false);
  assert.equal(left.coverage.finallyNormalContinuation, 'ONLY_NON_ABRUPT_ENTRIES');
  const leftReturns = left.nodes.filter(node => node.kind === 'return');
  const after = leftReturns.reduce((later, node) => node.startByte > later.startByte ? node : later);
  const assignment = left.nodes.find(node => node.kind === 'statement');
  assert.equal(left.unreachableNodes.some(node => node.id === after.id), true);
  assert.equal(left.unreachableNodes.some(node => node.id === assignment.id), false);
  assert.equal(leftReturns.filter(node => !left.unreachableNodes.some(deadNode => deadNode.id === node.id)).length, 2);

  const maybe = [
    'export function maybe(value: number): number {',
    '  try {',
    '    if (value < 0) return 0;',
    '  } finally {',
    '    value = 2;',
    '  }',
    '  return value;',
    '}',
    '',
  ].join('\n');
  const continued = summarizeSyntacticReachability(maybe, 'src/maybe.ts');
  const continuedReturns = continued.nodes.filter(node => node.kind === 'return');
  assert.equal(continued.unreachableNodes.some(node => node.kind === 'return'), false);
  assert.equal(continuedReturns.length, 2);
});

test('a loop exit stays reachable and a nested function is its own region', () => {
  const source = [
    'export function spin(): number {',
    '  while (true) { return 1; }',
    '  return 2;',
    '}',
    'export function outer(): number {',
    '  return 3;',
    '  function inner(): number { return 4; }',
    '}',
    '',
  ].join('\n');
  const result = summarizeSyntacticReachability(source, 'src/regions.ts');
  const spin = region(result, 'spin');
  const spinReturns = result.nodes.filter(node => node.kind === 'return' && spin.reachableNodeIds.includes(node.id));
  assert.equal(spinReturns.length, 2);
  const outer = region(result, 'outer');
  const inner = region(result, 'inner');
  assert.equal(outer.kind, 'function');
  assert.equal(inner.kind, 'function');
  assert.equal(inner.reachableNodeIds.includes(outer.entry), false);
  const innerReturn = result.nodes.find(node => node.id === inner.entry);
  assert.equal(innerReturn.kind, 'return');
  assert.equal(result.unreachableNodes.some(node => node.id === innerReturn.id), false);
});

test('rejects JSX and does not treat a syntax error as reachable source', () => {
  const tsx = summarizeSyntacticReachability('export const value = 1;\n', 'src/view.tsx');
  assert.equal(tsx.status, 'UNSUPPORTED');
  assert.equal(tsx.coverage.reachability, 'NOT_APPLICABLE');
  assert.equal(tsx.unreachableNodes.length, 0);
  assert.equal(tsx.executed, false);
  const broken = summarizeSyntacticReachability('export function (\n', 'src/broken.ts');
  assert.equal(broken.status, 'FAILED');
  assert.equal(broken.coverage.reachability, 'NOT_APPLICABLE');
  assert.throws(() => summarizeSyntacticReachability('export const value = 1;\n', '../escape.ts'));
});

test('worker parses stdin as data and the adapter rejects semantic or data-flow claims', async () => {
  const source = 'export function stop(): number { return 1; const value = 2; return value; }\n';
  const request = JSON.stringify({
    schemaVersion: 1, path: 'src/stop.ts', revisionSha256: 'a'.repeat(64),
    sourceSha256: hash(source), sourceBase64: Buffer.from(source).toString('base64'),
  });
  const child = spawnSync(process.execPath, ['tools/typescript-syntactic-reachability-worker.mjs'], {
    cwd: new URL('..', import.meta.url), input: request, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr);
  const workerResult = JSON.parse(child.stdout);
  assert.equal(workerResult.status, 'STRUCTURED');
  assert.equal(workerResult.executed, false);
  assert.equal(workerResult.coverage.reachability, 'SYNTACTIC_FROM_REGION_ENTRY');
  assert.equal(workerResult.compiler.implementationSha256, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
  assert.equal(workerResult.unreachableNodes.some(node => node.kind === 'statement' || node.kind === 'return'), true);
  const analyze = createTypeScriptReachabilityAdapter({execute: async options => {
    assert.equal(options.network, 'none');
    assert.equal(options.command, '/usr/local/bin/node');
    return {exitCode: 0, cleanupVerified: true, stdout: child.stdout};
  }, workerPath});
  const adapted = await analyze({path: 'src/stop.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)});
  assert.equal(adapted.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(adapted.coverage.dataFlow, 'NOT_IMPLEMENTED');
  assert.equal(adapted.coverage.reachability, 'SYNTACTIC_FROM_REGION_ENTRY');
  const claimed = createTypeScriptReachabilityAdapter({execute: async () => ({
    exitCode: 0, cleanupVerified: true,
    stdout: JSON.stringify({...workerResult, executed: true, coverage: {...workerResult.coverage, dataFlow: 'IMPLEMENTED'}}),
  }), workerPath});
  await assert.rejects(claimed({path: 'src/stop.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)}));
  assert.throws(() => createTypeScriptReachabilityAdapter({execute() {}, workerPath: 'worker.mjs'}));
});
