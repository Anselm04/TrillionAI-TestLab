import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {canonicalGoSyntaxReport, goSyntaxRequest} from '../src/go-sample-assurance.js';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {resolveParsedGoImports} from '../src/go-submitted-imports.js';

const worker = process.argv[2];
assert.ok(worker, 'A pinned Go syntax worker is required');
const revisionSha256 = createHash('sha256').update('Go import integration fixture').digest('hex');
const fixtures = {
  'main.go': 'package main\nimport "example.com/app/lib"\n',
  'lib/lib.go': 'package lib\nimport "fmt"\n',
};
const files = [];
const reports = [];
for (const [path, text] of Object.entries(fixtures)) {
  const source = Buffer.from(text);
  const sourceSha256 = createHash('sha256').update(source).digest('hex');
  files.push({path, sourceSha256});
  const output = spawnSync(worker, [], {
    input: JSON.stringify({schemaVersion: 1, path, sourceSha256, revisionSha256, sourceBase64: source.toString('base64')}),
    encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024
  });
  assert.ifError(output.error);
  assert.equal(output.status, 0);
  reports.push(JSON.parse(output.stdout));
}
const graph = resolveParsedGoImports({modulePath: 'example.com/app', revisionSha256, files, reports});
assert.deepEqual(graph.files[0].dependencies, [
  {path: 'example.com/app/lib', category: 'resolved', files: ['lib/lib.go']}
]);
assert.deepEqual(graph.files[1].dependencies, [{path: 'fmt', category: 'external', files: []}]);
console.log('Pinned Go syntax worker reports resolved against the submitted fixture');

function checkTypes(call) {
  const typed = Object.entries({
    'main.go': `package main\nimport "example.com/app/lib"\nvar result int = ${call}`,
    'lib/lib.go': 'package lib\nfunc Read() int { return 7 }',
  }).map(([path, text]) => ({
    path, sourceSha256: createHash('sha256').update(text).digest('hex'),
    sourceBase64: Buffer.from(text).toString('base64'),
  }));
  const output = spawnSync(worker, ['--submitted-types'], {
    input: JSON.stringify({schemaVersion: 1, modulePath: 'example.com/app', revisionSha256, files: typed}),
    encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024
  });
  assert.ifError(output.error);
  assert.equal(output.status, 0);
  const result = JSON.parse(output.stdout);
  assert.equal(result.revisionSha256, revisionSha256);
  assert.equal(result.executed, false);
  assert.equal(result.buildSelection, 'NOT_EVALUATED');
  assert.deepEqual(result.files, typed.map(({path, sourceSha256}) => ({path, sourceSha256}))
    .sort((a, b) => a.path.localeCompare(b.path)));
  return result;
}

const correct = checkTypes('lib.Read()');
assert.equal(correct.status, 'CHECKED');
assert.deepEqual(correct.diagnostics, []);
const incorrect = checkTypes('lib.Read("incorrect")');
assert.equal(incorrect.status, 'TYPE_ERRORS');
assert.equal(incorrect.diagnostics[0].line, 3);
assert.equal(incorrect.files[incorrect.diagnostics[0].fileIndex].path, 'main.go');
assert.equal(incorrect.omittedDiagnostics, 0);
console.log('Pinned Go type checker compared positive and negative cross-package fixtures');

const suite = readFileSync(new URL('../tools/go-syntax/testdata/discovery/suite_test.go', import.meta.url));
const sample = {path: 'suite_test.go', revisionSha256, source: suite};
const request = goSyntaxRequest(sample);
function discover(input, args = ['--test-discovery']) {
  const output = spawnSync(worker, args, {
    input: JSON.stringify(input), encoding: 'utf8', timeout: 5000, maxBuffer: 384 * 1024
  });
  assert.ifError(output.error);
  assert.equal(output.status, 0);
  return JSON.parse(output.stdout);
}

const first = discover(request);
assert.deepEqual(first, discover(request));
assert.equal(first.status, 'PARSED');
assert.equal(first.executed, false);
assert.equal(first.sourceSha256, request.sourceSha256);
assert.equal(first.revisionSha256, revisionSha256);
assert.equal(first.sourceBytes, suite.byteLength);
assert.equal(first.testDiscovery.status, 'SCANNED');
assert.equal(first.testDiscovery.buildSelection, 'NOT_EVALUATED');
assert.equal(first.testDiscovery.runtimeCoverage, 'NOT_MEASURED');
const slice = ({startByte, endByte}) => suite.toString('utf8', startByte, endByte);
assert.equal(slice(first.testDiscovery.testingImport), 'check "testing"');
assert.equal(slice(first.testDiscovery.testMainHarness), 'func TestMain(m *check.M) { os.Exit(m.Run()) }');
assert.deepEqual(first.testDiscovery.candidates.map(item => [item.kind, slice(item).split('(')[0]]), [
  ['TEST', 'func TestΔ'], ['BENCHMARK', 'func BenchmarkLength'], ['FUZZ', 'func FuzzLength']
]);
assert.doesNotMatch(JSON.stringify(first), /TestΔ|BenchmarkLength|FuzzLength|unexpected UTF-8/);
assert.equal(canonicalGoSyntaxReport(first, sample), null);
const ordinary = discover(request, []);
assert.equal(Object.hasOwn(ordinary, 'testDiscovery'), false);
assert.deepEqual(ordinary.imports, ['os', 'testing']);
assert.equal(discover({...request, sourceSha256: '0'.repeat(64)}).status, 'BLOCKED');
assert.equal(discover({...request, revisionSha256: 'invalid'}).status, 'BLOCKED');
const wrong = discover(goSyntaxRequest({...sample, source: Buffer.from(suite.toString().replace('*check.F', '*check.T'))}));
assert.equal(wrong.testDiscovery.status, 'INCOMPLETE');
assert.deepEqual(wrong.testDiscovery.candidates, []);
console.log('Pinned Go discovery separated candidates, harness, invalid signatures and ordinary syntax reports');
