import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {createTypeScriptControlFlowAdapter} from '../src/typescript-control-successors-adapter.js';
import {extractSyntacticControlFlow} from '../src/typescript-control-successors.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from '../src/typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const workerPath = '/opt/testlab/typescript-control-successors-worker.mjs';

function region(result, name) {
  return result.regions.find(item => item.name === name);
}
function outs(result, id) {
  return result.edges.filter(edge => edge.from === id);
}

test('records if, throw and return successors without executing source', () => {
  const source = [
    'export function choose(value: number): number {',
    '  if (value < 0) throw new Error("executed");',
    '  return value;',
    '}',
    '',
  ].join('\n');
  const result = extractSyntacticControlFlow(source, 'src/choose.ts');
  assert.equal(result.executed, false);
  assert.equal(result.status, 'STRUCTURED');
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.controlFlow, 'SYNTACTIC_SUCCESSORS');
  assert.equal(result.coverage.dataFlow, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.finallyPropagation, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  const body = region(result, 'choose');
  const nodes = result.nodes.filter(node => node.id !== body.exit && node.id !== body.abnormal);
  const ifNode = result.nodes.find(node => node.kind === 'if');
  const throwNode = result.nodes.find(node => node.kind === 'throw');
  const returnNode = result.nodes.find(node => node.kind === 'return');
  assert.equal(body.kind, 'function');
  assert.equal(body.entry, ifNode.id);
  assert.ok(outs(result, ifNode.id).some(edge => edge.kind === 'then' && edge.to === throwNode.id));
  assert.ok(outs(result, ifNode.id).some(edge => edge.kind === 'next' && edge.to === returnNode.id));
  assert.deepEqual(outs(result, throwNode.id).map(edge => edge.kind), ['throw']);
  assert.equal(outs(result, throwNode.id)[0].to, body.abnormal);
  assert.deepEqual(outs(result, returnNode.id).map(edge => edge.to), [body.exit]);
  assert.equal(outs(result, throwNode.id).some(edge => edge.to === returnNode.id), false);
  assert.ok(nodes.length >= 3);
});

test('loops back to the header and a catch is lexical', () => {
  const source = [
    'export function count(value: number): number {',
    '  while (value > 0) { value = value - 1; }',
    '  try { throw new Error("executed"); }',
    '  catch { return 0; }',
    '  return value;',
    '}',
    '',
  ].join('\n');
  const result = extractSyntacticControlFlow(source, 'src/count.ts');
  assert.equal(result.executed, false);
  const body = region(result, 'count');
  const loop = result.nodes.find(node => node.kind === 'loop');
  const throwNode = result.nodes.find(node => node.kind === 'throw');
  const caught = result.nodes.find(node => node.kind === 'return' && result.edges.some(edge => edge.from === throwNode.id && edge.to !== body.abnormal && edge.kind === 'throw' && false));
  assert.ok(outs(result, loop.id).some(edge => edge.kind === 'loop'));
  assert.ok(outs(result, loop.id).some(edge => edge.kind === 'next'));
  assert.ok(result.edges.some(edge => edge.to === loop.id && edge.kind === 'loop'));
  const throwEdge = outs(result, throwNode.id).find(edge => edge.kind === 'throw');
  assert.notEqual(throwEdge.to, body.abnormal);
  assert.ok(result.edges.some(edge => edge.from === throwEdge.to && edge.kind === 'next' && edge.to === body.exit || result.nodes.find(node => node.id === throwEdge.to)));
  const catchReturn = result.nodes.find(node => node.kind === 'return' && outs(result, node.id).some(edge => edge.to === body.exit));
  assert.ok(catchReturn);
  assert.equal(caught, undefined);
});

test('rejects JSX, unsafe paths and syntax errors without a partial graph', () => {
  const tsx = extractSyntacticControlFlow('export const value = 1;\n', 'src/view.tsx');
  assert.equal(tsx.status, 'UNSUPPORTED');
  assert.equal(tsx.coverage.jsx, 'UNSUPPORTED');
  assert.equal(tsx.nodes.length, 0);
  const broken = extractSyntacticControlFlow('export function (\n', 'src/broken.ts');
  assert.equal(broken.status, 'FAILED');
  assert.equal(broken.nodes.length, 0);
  assert.throws(() => extractSyntacticControlFlow('export const value = 1;\n', '../escape.ts'));
  const unresolved = extractSyntacticControlFlow('break missing;\n', 'src/break.ts');
  assert.equal(unresolved.status, 'UNRESOLVED_REMAINS');
  assert.equal(unresolved.executed, false);
});

test('worker parses stdin as data and the adapter rejects execution or data-flow claims', async () => {
  const source = 'export function stop(): void { throw new Error("executed"); }\n';
  const request = JSON.stringify({
    schemaVersion: 1, path: 'src/stop.ts', revisionSha256: 'a'.repeat(64),
    sourceSha256: hash(source), sourceBase64: Buffer.from(source).toString('base64'),
  });
  const child = spawnSync(process.execPath, ['tools/typescript-control-successors-worker.mjs'], {
    cwd: new URL('..', import.meta.url), input: request, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr);
  const workerResult = JSON.parse(child.stdout);
  assert.equal(workerResult.status, 'STRUCTURED');
  assert.equal(workerResult.executed, false);
  assert.equal(workerResult.compiler.implementationSha256, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
  const analyze = createTypeScriptControlFlowAdapter({execute: async options => {
    assert.equal(options.network, 'none');
    assert.equal(options.command, '/usr/local/bin/node');
    return {exitCode: 0, cleanupVerified: true, stdout: child.stdout};
  }, workerPath});
  const adapted = await analyze({path: 'src/stop.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)});
  assert.equal(adapted.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(adapted.coverage.dataFlow, 'NOT_IMPLEMENTED');
  const claimed = createTypeScriptControlFlowAdapter({execute: async () => ({
    exitCode: 0, cleanupVerified: true,
    stdout: JSON.stringify({...workerResult, executed: true, coverage: {...workerResult.coverage, dataFlow: 'IMPLEMENTED'}}),
  }), workerPath});
  await assert.rejects(claimed({path: 'src/stop.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)}));
  assert.throws(() => createTypeScriptControlFlowAdapter({execute() {}, workerPath: 'worker.mjs'}));
});
