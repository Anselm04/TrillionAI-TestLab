import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {createTypeScriptDataFlowAdapter} from '../src/typescript-syntactic-dataflow-adapter.js';
import {summarizeSyntacticDataFlow} from '../src/typescript-syntactic-dataflow.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from '../src/typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const workerPath = '/opt/testlab/typescript-syntactic-dataflow-worker.mjs';

function def(result, name, kind) {
  return result.definitions.filter(item => item.name === name && item.kind === kind);
}
function reads(result, name) {
  return result.reads.filter(item => item.name === name);
}

test('an assignment kills the earlier definition on a straight path', () => {
  const source = [
    'export function add(value: number): number {',
    '  let total = value;',
    '  total = total + 1;',
    '  return total;',
    '}',
    '',
  ].join('\n');
  const result = summarizeSyntacticDataFlow(source, 'src/add.ts');
  assert.equal(result.executed, false);
  assert.equal(result.status, 'STRUCTURED');
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.dataFlow, 'SYNTACTIC_REACHING_DEFINITIONS');
  assert.equal(result.coverage.aliases, 'NOT_MODELED');
  assert.equal(result.coverage.fields, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  const parameter = def(result, 'value', 'parameter')[0];
  const declaration = def(result, 'total', 'declaration')[0];
  const assignment = def(result, 'total', 'assignment')[0];
  const valueRead = reads(result, 'value').find(item => item.status === 'REACHING');
  const totalReads = reads(result, 'total').filter(item => item.status === 'REACHING');
  assert.ok(parameter && declaration && assignment && valueRead);
  assert.deepEqual(valueRead.definitionIds, [parameter.id]);
  assert.equal(totalReads.length, 2);
  assert.deepEqual(totalReads[0].definitionIds, [declaration.id]);
  assert.deepEqual(totalReads[1].definitionIds, [assignment.id]);
});

test('both branches reach a join and a dead assignment does not flow backward', () => {
  const branched = [
    'export function choose(flag: boolean): number {',
    '  let total = 0;',
    '  if (flag) total = 1;',
    '  else total = 2;',
    '  return total;',
    '}',
    '',
  ].join('\n');
  const both = summarizeSyntacticDataFlow(branched, 'src/choose.ts');
  const initial = def(both, 'total', 'declaration')[0];
  const assignments = def(both, 'total', 'assignment');
  const returned = reads(both, 'total').find(item => item.definitionIds.length === 2);
  assert.equal(assignments.length, 2);
  assert.ok(returned);
  assert.deepEqual(returned.definitionIds, assignments.map(item => item.id).sort((left, right) => left - right));
  assert.equal(returned.definitionIds.includes(initial.id), false);

  const maybe = [
    'export function maybe(flag: boolean): number {',
    '  let total = 0;',
    '  if (flag) total = 1;',
    '  return total;',
    '}',
    '',
  ].join('\n');
  const either = summarizeSyntacticDataFlow(maybe, 'src/maybe.ts');
  const eitherInitial = def(either, 'total', 'declaration')[0];
  const eitherAssignment = def(either, 'total', 'assignment')[0];
  const eitherReturn = reads(either, 'total').at(-1);
  assert.deepEqual(eitherReturn.definitionIds, [eitherInitial.id, eitherAssignment.id].sort((left, right) => left - right));

  const dead = [
    'export function dead(value: number): number {',
    '  return value;',
    '  value = 2;',
    '  return value;',
    '}',
    '',
  ].join('\n');
  const stopped = summarizeSyntacticDataFlow(dead, 'src/dead.ts');
  const parameter = def(stopped, 'value', 'parameter')[0];
  const assignment = def(stopped, 'value', 'assignment')[0];
  const live = reads(stopped, 'value').filter(item => item.status === 'REACHING');
  const unreachable = reads(stopped, 'value').filter(item => item.status === 'NOT_REACHABLE');
  assert.equal(live.length, 1);
  assert.deepEqual(live[0].definitionIds, [parameter.id]);
  assert.equal(live[0].definitionIds.includes(assignment.id), false);
  assert.equal(unreachable.length, 1);
});

test('fields, imports and captures are not modeled as reaching definitions', () => {
  const source = [
    "import { readFile } from 'node:fs';",
    'export function outer(value: { n: number }): number {',
    '  let total = 1;',
    '  value.n = 1;',
    '  function inner(): number { return total; }',
    '  return value.n;',
    '}',
    'export function load(): string { return readFile("a"); }',
    '',
  ].join('\n');
  const result = summarizeSyntacticDataFlow(source, 'src/limits.ts');
  assert.equal(result.executed, false);
  assert.equal(result.coverage.fields, 'NOT_MODELED');
  assert.equal(result.coverage.captures, 'NOT_MODELED');
  assert.equal(result.definitions.some(item => item.name === 'n'), false);
  const valueRead = reads(result, 'value').find(item => item.status === 'REACHING');
  assert.deepEqual(valueRead.definitionIds, [def(result, 'value', 'parameter')[0].id]);
  const captured = reads(result, 'total').find(item => item.status === 'NOT_MODELED');
  assert.ok(captured);
  const imported = reads(result, 'readFile').find(item => item.status === 'NOT_MODELED');
  assert.ok(imported);
  assert.equal(result.definitions.some(item => item.name === 'readFile'), false);
});

test('rejects JSX without claiming data flow', () => {
  const tsx = summarizeSyntacticDataFlow('export const value = 1;\n', 'src/view.tsx');
  assert.equal(tsx.status, 'UNSUPPORTED');
  assert.equal(tsx.coverage.dataFlow, 'NOT_APPLICABLE');
  assert.equal(tsx.executed, false);
  assert.equal(tsx.definitions.length, 0);
  assert.throws(() => summarizeSyntacticDataFlow('export const value = 1;\n', '../escape.ts'));
});

test('worker parses stdin as data and the adapter rejects semantic claims', async () => {
  const source = 'export function add(value: number): number { let total = value; return total; }\n';
  const request = JSON.stringify({
    schemaVersion: 1, path: 'src/add.ts', revisionSha256: 'a'.repeat(64),
    sourceSha256: hash(source), sourceBase64: Buffer.from(source).toString('base64'),
  });
  const child = spawnSync(process.execPath, ['tools/typescript-syntactic-dataflow-worker.mjs'], {
    cwd: new URL('..', import.meta.url), input: request, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr);
  const workerResult = JSON.parse(child.stdout);
  assert.equal(workerResult.status, 'STRUCTURED');
  assert.equal(workerResult.executed, false);
  assert.equal(workerResult.coverage.dataFlow, 'SYNTACTIC_REACHING_DEFINITIONS');
  assert.equal(workerResult.compiler.implementationSha256, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
  const analyze = createTypeScriptDataFlowAdapter({execute: async options => {
    assert.equal(options.network, 'none');
    assert.equal(options.command, '/usr/local/bin/node');
    return {exitCode: 0, cleanupVerified: true, stdout: child.stdout};
  }, workerPath});
  const adapted = await analyze({path: 'src/add.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)});
  assert.equal(adapted.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(adapted.coverage.captures, 'NOT_MODELED');
  const claimed = createTypeScriptDataFlowAdapter({execute: async () => ({
    exitCode: 0, cleanupVerified: true,
    stdout: JSON.stringify({...workerResult, semanticAnalysis: 'IMPLEMENTED', coverage: {...workerResult.coverage, aliases: 'MODELED'}}),
  }), workerPath});
  await assert.rejects(claimed({path: 'src/add.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)}));
  assert.throws(() => createTypeScriptDataFlowAdapter({execute() {}, workerPath: 'worker.mjs'}));
});
