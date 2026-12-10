import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {createTypeScriptSyntaxAdapter} from '../src/typescript-syntax-adapter.js';
import {extractTypeScriptDeclarations, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from '../src/typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const workerPath = '/opt/testlab/typescript-syntax-worker.mjs';

test('dispatches TypeScript source only through the isolated executor', async () => {
  const sourceBytes = Buffer.from('import value from "./value.js";\nexport function add(value: number): number { return value; }\n');
  let request;
  const analyze = createTypeScriptSyntaxAdapter({execute: async options => {
    request = options;
    const payload = JSON.parse(options.input.toString('utf8'));
    const parsed = extractTypeScriptDeclarations(Buffer.from(payload.sourceBase64, 'base64').toString('utf8'), payload.path);
    return {exitCode: 0, cleanupVerified: true, stdout: JSON.stringify({...parsed, revisionSha256: payload.revisionSha256, executed: false})};
  }, workerPath});
  const result = await analyze({path: 'src/sample.ts', sourceBytes, revisionSha256: 'b'.repeat(64)});
  assert.equal(request.command, '/usr/local/bin/node');
  assert.equal(request.network, 'none');
  assert.equal(request.readOnlySource, true);
  assert.equal(request.noSecrets, true);
  assert.deepEqual(request.args, [workerPath]);
  assert.equal(result.parseStatus, 'PARSED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.symbols.find(item => item.name === 'add').name, 'add');
  assert.equal(result.sourceSha256, hash(sourceBytes));
  assert.equal(result.compiler.implementationSha256, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
});

test('refuses a relative worker, unverified cleanup, and a result that claims execution or type checking', async () => {
  assert.throws(() => createTypeScriptSyntaxAdapter({execute() {}, workerPath: 'worker.mjs'}));
  const analyze = createTypeScriptSyntaxAdapter({
    execute: async () => ({exitCode: 0, cleanupVerified: false, stdout: '{}'}),
    workerPath,
  });
  await assert.rejects(analyze({path: 'src/sample.ts', sourceBytes: Buffer.from('export const value = 1;\n'), revisionSha256: 'b'.repeat(64)}));
  const claimed = createTypeScriptSyntaxAdapter({execute: async () => ({
    exitCode: 0, cleanupVerified: true,
    stdout: JSON.stringify({
      schemaVersion: 1, parseStatus: 'PARSED', executed: true, language: 'typescript', sourcePath: 'src/sample.ts',
      sourceSha256: hash('export const value = 1;\n'), revisionSha256: 'b'.repeat(64), semanticAnalysis: 'PASSED',
      compiler: {version: '6.0.3', implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256},
      coverage: {grammar: 'TYPESCRIPT_6.0.3_PARSE_ONLY', jsx: 'UNSUPPORTED', typeChecking: 'IMPLEMENTED'},
    }),
  }), workerPath});
  await assert.rejects(claimed({path: 'src/sample.ts', sourceBytes: Buffer.from('export const value = 1;\n'), revisionSha256: 'b'.repeat(64)}));
});
