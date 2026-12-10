import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {createTypeScriptBindingAdapter} from '../src/typescript-bindings-adapter.js';
import {resolveIntraFileBindings} from '../src/typescript-bindings.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from '../src/typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const workerPath = '/opt/testlab/typescript-bindings-worker.mjs';

test('resolves shadowed locals and does not execute source', () => {
  const source = [
    'const value = 1;',
    'export function wrap(value: number): number {',
    '  if (value < 0) throw new Error("executed");',
    '  return value;',
    '}',
    'export const outer = value;',
    '',
  ].join('\n');
  const result = resolveIntraFileBindings(source, 'src/shadow.ts');
  assert.equal(result.executed, false);
  assert.equal(result.status, 'UNRESOLVED_REMAINS');
  assert.equal(result.semanticAnalysis, 'INTRA_FILE_BINDINGS_ONLY');
  assert.equal(result.coverage.imports, 'NOT_RESOLVED');
  assert.equal(result.coverage.controlFlow, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.catalogSemanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  const returned = result.references.filter(reference => reference.name === 'value');
  assert.equal(returned.length, 3);
  const parameterAt = source.indexOf('value: number');
  const constAt = source.indexOf('const value');
  assert.equal(returned[0].status, 'LOCAL');
  assert.equal(returned[0].declarationStartByte, parameterAt);
  assert.equal(returned[1].status, 'LOCAL');
  assert.equal(returned[1].declarationStartByte, parameterAt);
  assert.equal(returned[2].status, 'LOCAL');
  assert.equal(returned[2].declarationStartByte, constAt + 'const '.length);
  assert.ok(result.references.some(reference => reference.name === 'Error' && reference.status === 'UNRESOLVED'));
});

test('binds an import locally without resolving or reading the module', () => {
  const source = 'import secret from "fs";\nexport const value = secret;\nsecret.readFileSync("/etc/hostname");\n';
  const result = resolveIntraFileBindings(source, 'src/import.ts');
  assert.equal(result.executed, false);
  assert.equal(result.status, 'UNRESOLVED_REMAINS');
  assert.ok(result.references.filter(reference => reference.name === 'secret').every(reference => reference.status === 'LOCAL'));
  assert.deepEqual(result.modules, [{specifier: 'fs', status: 'UNRESOLVED'}]);
  assert.equal(result.references.some(reference => /root:|\/etc\/hostname/.test(reference.name)), false);
  assert.equal(result.diagnostics.some(diagnostic => /root:/.test(diagnostic.message)), false);
});

test('leaves a free value unresolved and rejects unsafe or non-TypeScript paths', () => {
  const missing = resolveIntraFileBindings('export const value = missing;\n', 'src/missing.ts');
  assert.equal(missing.status, 'UNRESOLVED_REMAINS');
  assert.equal(missing.references.find(reference => reference.name === 'missing').status, 'UNRESOLVED');
  const tsx = resolveIntraFileBindings('export const value = 1;\n', 'src/view.tsx');
  assert.equal(tsx.status, 'UNSUPPORTED');
  assert.equal(tsx.coverage.jsx, 'UNSUPPORTED');
  const broken = resolveIntraFileBindings('export function (\n', 'src/broken.ts');
  assert.equal(broken.status, 'FAILED');
  assert.equal(broken.references.length, 0);
  assert.throws(() => resolveIntraFileBindings('export const value = 1;\n', '../escape.ts'));
});

test('worker parses stdin as data and the adapter rejects execution claims', async () => {
  const source = 'export const value = 1;\nexport const copy = value;\n';
  const request = JSON.stringify({
    schemaVersion: 1, path: 'src/local.ts', revisionSha256: 'a'.repeat(64),
    sourceSha256: hash(source), sourceBase64: Buffer.from(source).toString('base64'),
  });
  const child = spawnSync(process.execPath, ['tools/typescript-bindings-worker.mjs'], {
    cwd: new URL('..', import.meta.url), input: request, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr);
  const workerResult = JSON.parse(child.stdout);
  assert.equal(workerResult.status, 'RESOLVED_LOCAL');
  assert.equal(workerResult.executed, false);
  assert.equal(workerResult.references[0].status, 'LOCAL');
  assert.equal(workerResult.compiler.implementationSha256, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
  const analyze = createTypeScriptBindingAdapter({execute: async options => {
    assert.equal(options.network, 'none');
    assert.equal(options.command, '/usr/local/bin/node');
    return {exitCode: 0, cleanupVerified: true, stdout: child.stdout};
  }, workerPath});
  const adapted = await analyze({path: 'src/local.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)});
  assert.equal(adapted.status, 'RESOLVED_LOCAL');
  assert.equal(adapted.semanticAnalysis, 'INTRA_FILE_BINDINGS_ONLY');
  const claimed = createTypeScriptBindingAdapter({execute: async () => ({
    exitCode: 0, cleanupVerified: true,
    stdout: JSON.stringify({...workerResult, executed: true, semanticAnalysis: 'IMPLEMENTED'}),
  }), workerPath});
  await assert.rejects(claimed({path: 'src/local.ts', sourceBytes: Buffer.from(source), revisionSha256: 'a'.repeat(64)}));
  assert.throws(() => createTypeScriptBindingAdapter({execute() {}, workerPath: 'worker.mjs'}));
});
