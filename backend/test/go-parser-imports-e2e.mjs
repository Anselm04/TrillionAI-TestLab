import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {canonicalGoSyntaxReport, createGoSampleRuntime, goSyntaxRequest, reviewGoSample} from '../src/go-sample-assurance.js';
import {spawnSync} from 'node:child_process';
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto';
import {chmod, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DurableExecution} from '../src/durable-execution.js';
import {reviewGoSemanticEvidence} from '../src/go-semantic-evidence.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {verifySemanticEvidenceBundle} from '../src/semantic-evidence.js';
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

// Execute only this repository fixture. Neither the path nor the command
// comes from the submitted syntax request. Disable Go test result caching.
function go(args) {
  const output = spawnSync(process.argv[3] ?? 'go', args, {
    cwd: new URL('../tools/go-syntax/', import.meta.url),
    env: {...process.env, GO111MODULE: 'off', GOENV: 'off', GOTOOLCHAIN: 'local', GOFLAGS: ''},
    encoding: 'utf8', timeout: 90000, maxBuffer: 512 * 1024
  });
  assert.ifError(output.error);
  assert.equal(output.status, 0, output.stderr || output.stdout);
  return output.stdout.trim();
}

assert.equal(go(['env', 'GOVERSION']), first.toolchain);
const events = go(['test', '-json', '-count=1', '-cpu=1', '-bench=.', '-benchtime=1x', './testdata/discovery'])
  .split(/\r?\n/).map(line => JSON.parse(line));

function compareFixture(discovery, source, events) {
  assert.equal(discovery.status, 'SCANNED');
  const names = discovery.candidates.map(({startByte, endByte}) => {
    const declaration = source.toString('utf8', startByte, endByte);
    return /^func (\S+?)\(/u.exec(declaration)[1];
  });
  const pkg = events[0].Package;
  assert.match(pkg, /\/testdata\/discovery$/);
  assert.ok(events.every(event => event.Package === pkg && !['skip', 'fail'].includes(event.Action)));
  const outcomes = action => events.filter(event => event.Action === action && event.Test)
    .map(event => event.Test).sort();
  // The seed is a nested runtime case. The parser only records FuzzLength.
  const runs = [...names, 'FuzzLength/seed#0'].sort();
  assert.deepEqual(outcomes('run'), runs, 'Go fixture candidate drift');
  assert.deepEqual(outcomes('pass'), runs.filter(name => name !== 'BenchmarkLength'));
  // Go 1.27.5 emits a result line instead of a pass event for the benchmark.
  // It omits ns/op if the elapsed time rounds to zero. Require one iteration.
  // go test -json can split the benchmark name and measurement across writes.
  const output = events.filter(event => event.Action === 'output' && event.Test === 'BenchmarkLength')
    .map(event => event.Output).join('');
  const measurements = output.split(/\r?\n/).slice(0, -1).filter(line =>
    /^BenchmarkLength\s+1(?:\s+\d+(?:\.\d+)? ns\/op)?\s*$/.test(line));
  assert.equal(measurements.length, 1, 'Missing or duplicate one-iteration benchmark result');
  assert.equal(events[0].Action, 'start');
  assert.equal(events.at(-1).Action, 'pass');
  assert.equal(events.at(-1).Test, undefined);
}

compareFixture(first.testDiscovery, suite, events);
const renamed = Buffer.from(suite.toString().replace('TestΔ', 'TestChanged'));
const changed = discover(goSyntaxRequest({...sample, source: renamed}));
assert.throws(() => compareFixture(changed.testDiscovery, renamed, events), /Go fixture candidate drift/);
const incomplete = events.filter(event => !(event.Test === 'BenchmarkLength' && event.Action === 'output'));
assert.throws(() => compareFixture(first.testDiscovery, suite, incomplete), /one-iteration benchmark result/);
const benchmark = events.find(event => event.Test === 'BenchmarkLength' && event.Action === 'output' && !event.OutputType);
const withChunks = (...chunks) => incomplete.flatMap(event =>
  event.Test === 'BenchmarkLength' && event.Action === 'run'
    ? [event, ...chunks.map(Output => ({...benchmark, Output}))] : [event]);
const prefix = 'BenchmarkLength \t', measurement = '       1\t       110.0 ns/op\n';
compareFixture(first.testDiscovery, suite, withChunks(prefix, measurement));
for (const output of [withChunks(prefix), withChunks(prefix, '       1'), withChunks(prefix, '       2\n'),
  withChunks(prefix, measurement, prefix, measurement)]) {
  assert.throws(() => compareFixture(first.testDiscovery, suite, output), /one-iteration benchmark result/);
}
assert.throws(() => compareFixture(first.testDiscovery, suite, events.slice(0, -1)), assert.AssertionError);
console.log('Native Go fixture matched all candidates, ran the fuzz seed and measured one benchmark iteration');

// Keep the toolchain enrollment outside the syntax reports. These are the
// real worker and standard-library archives from the pinned local Go build.
const sha256 = data => createHash('sha256').update(data).digest('hex');
const digestRecord = record => sha256(JSON.stringify(record));
const archives = Object.fromEntries(go(['list', '-export', '-f', '{{.ImportPath}} {{.Export}}', 'go/parser', 'runtime'])
  .split(/\r?\n/).map(line => [line.slice(0, line.indexOf(' ')), line.slice(line.indexOf(' ') + 1)]));
const measureToolchain = () => ({
  analyzerSha256: sha256(readFileSync(worker)),
  grammarSha256: sha256(readFileSync(archives['go/parser'])),
  runtimeSha256: sha256(readFileSync(archives.runtime))
});
const workspace = await mkdtemp(join(tmpdir(), 'testlab-go-semantic-'));
try {
  const approvedToolchain = measureToolchain();
  const store = new HcieSourceStore(join(workspace, 'objects'));
  const path = 'src/π.go';
  const source = Buffer.from([
    'package sample', 'import (a "fmt"; b "fmt"; "strings")', 'type Counter int', 'var x, y int',
    'const unit = 1', '// Unicode π📦', '//line forged.go:4242', 'func (v Counter) Value() int {',
    '  return int(v)', '}', 'func local() { a.Println(b.Sprint(strings.ToLower("Δ"))) }',
    'func init() { panic("source must not run") }', ''
  ].join('\r\n'));
  const sample = {path, revisionSha256, source};
  const original = join(workspace, 'sample.go');
  await writeFile(original, source, {mode: 0o400});
  const captured = await store.capture(original);
  const inventoryEntries = [{path, ...captured, status: 'INDEXED', reason: null}];
  const producer = generateKeyPairSync('ed25519'), reviewer = generateKeyPairSync('ed25519');
  const parse = input => {
    assert.deepEqual(measureToolchain(), approvedToolchain);
    return discover(goSyntaxRequest(input), []);
  };
  const runtime = await createGoSampleRuntime({
    sample, parse, workerPrivateKey: producer.privateKey, reviewerPublicKey: reviewer.publicKey,
    bundleRoot: join(workspace, 'review'),
    review: input => reviewGoSample({...input, workerPublicKey: producer.publicKey,
      reviewerPrivateKey: reviewer.privateKey, rerun: () => parse(input.sample)})
  });
  const journal = new DurableExecution(join(workspace, 'runs.sqlite'), {profiles: runtime.profiles});
  let completed;
  try {
    const queued = journal.submit({profileId: 'go-1.27.5-syntax-sample', revisionSha256});
    completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: () => true});
    assert.equal(completed.state, 'VERIFIED');
  } finally { journal.close(); }
  const {observation} = completed.result;
  const reviewed = await runtime.readBundle(completed.runId);
  assert.equal(await runtime.verifyStored(observation, completed, reviewed), true);
  const {report} = reviewed;
  assert.deepEqual(report.imports, ['fmt', 'fmt', 'strings']);
  assert.deepEqual(reviewed.independentReport.imports, report.imports);
  const expected = {
    tenantId: 'qualified-fixture', runId: completed.runId, profileId: completed.profileId,
    definitionSha256: completed.definitionSha256, revisionSha256,
    inventoryDigest: sha256(revisionSha256 + '\n' + JSON.stringify(inventoryEntries[0]) + '\n'),
    policySha256: digestRecord(['go-semantic-fixture', approvedToolchain])
  };
  const replay = ({sample}) => ({report: parse(sample), toolchain: measureToolchain(), truncated: false});
  const project = options => reviewGoSemanticEvidence({
    sample, expected, observation, reviewed, inventoryEntries, approvedToolchain, store, replay,
    workerPublicKey: producer.publicKey, reviewerPublicKey: reviewer.publicKey, checkCapacity: () => true, ...options
  });
  const result = await project();
  const {bundle, sourceReview} = result;
  const retained = {...expected, bundleSha256: bundle.bundleSha256};
  assert.deepEqual(await project({expected: retained}), result);
  assert.equal(verifySemanticEvidenceBundle(bundle), true);
  assert.equal(bundle.schemaVersion, 2);
  assert.equal(bundle.sourceFiles[0].toolchain.grammarSha256, approvedToolchain.grammarSha256);
  assert.equal(sourceReview.status, 'SOURCE_RANGES_VERIFIED');
  assert.equal(sourceReview.verifiedSymbols, 2);
  assert.equal(sourceReview.semanticCompletenessVerified, false);
  assert.equal(result.executed, false);
  assert.equal(result.productionReady, false);
  assert.equal(result.declarationsWithoutSymbols, 5);
  assert.deepEqual(result.declarations, report.declarations);
  assert.equal(bundle.references.length, 0);
  assert.deepEqual(bundle.completedCapabilities, []);
  const symbols = [...bundle.symbols].sort((a, b) => a.startByte - b.startByte);
  assert.deepEqual(symbols.map(s => [s.name, s.kind, s.exported, s.startLine, s.endLine]), [
    ['Value', 'METHOD', true, 8, 10], ['local', 'FUNCTION', false, 11, 11]
  ]);
  assert.equal(source.toString('utf8', symbols[0].startByte, symbols[0].endByte),
    'func (v Counter) Value() int {\r\n  return int(v)\r\n}');
  assert.deepEqual(bundle.dependencies.map(d => [d.requested, d.status]), [
    ['fmt', 'UNRESOLVED'], ['strings', 'UNRESOLVED']
  ]);
  assert.equal(result.importOccurrenceCount, 3);
  assert.equal(result.uniqueImportPathCount, 2);
  assert.equal(result.resolutionVerified, false);
  assert.equal(result.reportSha256, observation.reportSha256);
  assert.equal(digestRecord(report), observation.reportSha256);
  assert.deepEqual(report.imports, ['fmt', 'fmt', 'strings']);
  assert.equal(await runtime.verifyStored(observation, completed, reviewed), true);
  const collapsed = structuredClone(reviewed);
  collapsed.report.imports.shift();
  await assert.rejects(project({reviewed: collapsed}), /Unverified Go/);

  const changed = structuredClone(reviewed);
  changed.report.declarations[4].startLine = 4242;
  const badReceipt = structuredClone(reviewed);
  badReceipt.decision.body.decision = 'BLOCKED';
  for (const options of [
    {reviewed: changed}, {reviewed: badReceipt}, {reviewerPublicKey: producer.publicKey},
    {expected: {...retained, tenantId: 'unrelated'}}, {expected: {...retained, policySha256: '1'.repeat(64)}},
    {expected: {...expected, runId: randomUUID()}}, {expected: {...expected, inventoryDigest: '0'.repeat(64)}},
    {sample: {...sample, source: Buffer.concat([source, Buffer.from(' ')])}},
    {observation: {...observation, reportSha256: '0'.repeat(64)}},
    {observation: {...observation, status: 'FAILED'}},
    {inventoryEntries: []}, {inventoryEntries: [...inventoryEntries, {...inventoryEntries[0], path: 'other.go'}]},
    {inventoryEntries: [{...inventoryEntries[0], status: 'PENDING'}]},
    {approvedToolchain: {...approvedToolchain, runtimeSha256: '0'.repeat(64)}}
  ]) await assert.rejects(project(options), /Unverified Go|inventory digest mismatch/);

  for (const change of [
    row => { row.truncated = true; },
    row => { row.report.status = 'TRUNCATED'; },
    row => { row.report.status = 'UNSUPPORTED'; },
    row => { row.report.status = 'FAILED'; },
    row => { row.report.declarations.pop(); },
    row => { row.report.declarations[4].startByte++; },
    row => { row.report.imports[0] = 'unrelated'; },
    row => { row.report.imports.shift(); }, // Same v2 paths, missing a signed occurrence.
    row => { row.toolchain.analyzerSha256 = 'f'.repeat(64); },
    row => { row.toolchain.grammarSha256 = 'f'.repeat(64); }
  ]) {
    await assert.rejects(project({replay: input => {
      const row = replay(input);
      change(row);
      return row;
    }}), /Unverified Go/);
  }
  await assert.rejects(project({signal: AbortSignal.abort()}), {name: 'AbortError'});
  await assert.rejects(project({checkCapacity: () => false}), /paused/);
  const preserved = join(await store.root(), captured.sha256);
  await chmod(preserved, 0o600);
  await assert.rejects(project(), /SEMANTIC_SOURCE_NOT_IMMUTABLE/);
  await writeFile(preserved, Buffer.alloc(source.length, 32));
  await chmod(preserved, 0o400);
  await assert.rejects(project(), /SEMANTIC_SOURCE_DIGEST_MISMATCH/);
  console.log('Go semantic projection reproduced signed declarations and rejected scope, replay and HCIE object drift');
} finally {
  await rm(workspace, {recursive: true, force: true});
}
