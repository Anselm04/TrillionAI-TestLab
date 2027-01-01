import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import fixtures from './fixtures/python-discovery.json' with {type: 'json'};
import {discoverPythonTestDeclarations, discoverReviewedPythonTests} from '../src/python-test-discovery.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';

const revisionSha256 = 'a'.repeat(64);
const invalid = /Inconsistent Python discovery evidence/;
const scan = (...files) => discoverPythonTestDeclarations({files, revisionSha256});

// python_ast_worker_test.py reproduces the parser fields directly from
// each source. Group the AST metadata as the isolated sample adapter does.
function fixture(path) {
  const {text, report} = structuredClone(fixtures.find(f => f.report.sourcePath === path));
  const {topLevelNodes, sourcePath, sourceSha256, revisionSha256, language, languageVersion} = report;
  report.parserEvidence = {topLevelNodes, sourcePath, sourceSha256, revisionSha256, language, languageVersion};
  return {source: Buffer.from(text), report};
}

test('pytest and unittest candidates use exact UTF-8 spans and immediate scopes in path order', () => {
  const py = fixture('test_π.py'), unit = fixture('test_unit.py'), alias = fixture('test_alias.py');
  const result = scan(py, unit, alias);
  assert.equal(result.status, 'SCANNED');
  assert.equal(result.executed, false);
  assert.equal(result.runtimeCoverage, 'NOT_MEASURED');
  assert.equal(result.packageIdentity, 'NOT_VERIFIED');
  assert.equal(result.productionReady, false);
  assert.deepEqual(result, scan(alias, py, unit));
  const [a, u, p] = result.files;
  assert.deepEqual(p.frameworks, [{module: 'pytest', startByte: 10, endByte: 29, startLine: 2, endLine: 2}]);
  assert.deepEqual(p.tests, [{framework: 'pytest', kind: 'FUNCTION', startByte: 31, endByte: 65, startLine: 3, endLine: 4}]);
  assert.equal(py.source.toString('utf8', 31, 65), "def test_例():\r\n    assert '🎉'");
  assert.deepEqual(u.tests, [{framework: 'unittest', kind: 'METHOD', startByte: 63, endByte: 86, startLine: 3, endLine: 3}]);
  assert.equal(u.frameworks[0].module, 'unittest');
  assert.equal(a.tests.length, 1);
  assert.equal(a.tests[0].startLine, 3);
  assert.equal(a.tests[0].endByte, alias.source.length);
  assert.doesNotMatch(JSON.stringify(result), /🎉|test_例|test_nested|testThis|Example|test_ok/);
});

test('a lookalike import or non-test filename does not establish a candidate', () => {
  const [helper, lookalike] = scan(fixture('helper.py'), fixture('test_not.py')).files;
  assert.equal(helper.frameworks[0].module, 'pytest');
  assert.deepEqual(helper.tests, []);
  assert.deepEqual(lookalike.frameworks, []);
  assert.deepEqual(lookalike.tests, []);
});

test('unsupported syntax, mixed frameworks, rebinding and incomplete parses discard all files', () => {
  const clean = fixture('test_unit.py');
  const incomplete = file => {
    const result = scan(clean, file);
    assert.equal(result.status, 'INCOMPLETE', file.report.sourcePath);
    assert.deepEqual(result.files, []);
  };
  for (const path of ['test_lost.py', 'test_rebound.py', 'test_mixed.py', 'test_unrelated.py', 'test_changed.py']) {
    incomplete(fixture(path));
  }
  for (const state of ['UNSUPPORTED', 'PARTIAL', 'FAILED']) {
    const file = fixture('test_π.py');
    file.report.parseStatus = state;
    file.report.parserEvidence = null;
    incomplete(file);
  }
  const truncated = fixture('test_π.py');
  truncated.report.coverage.truncated = true;
  incomplete(truncated);
});

test('revision, dependency, source, offset and scope mismatches cannot furnish discovery evidence', () => {
  for (const change of [
    r => r.parserEvidence.revisionSha256 = 'b'.repeat(64),
    r => r.parserEvidence.languageVersion = '3.13.0',
    r => r.parserEvidence.sourcePath = 'other.py',
    r => r.sourcePath = '../test.py',
    r => r.sourceBytes++,
    r => r.symbols[0].symbolId = r.symbols[1].symbolId,
    r => r.topLevelNodes[0].nodeId = r.topLevelNodes[1].nodeId,
    r => r.symbols[0].scopeId = r.symbols[1].symbolId,
    r => r.symbols[0].startByte++,
    r => r.symbols[0].startLine++,
    r => r.dependencies[0].requested = 'other',
    r => r.coverage.topLevelNodes--,
    r => r.completedCapabilities.pop(),
    r => { r.symbols[0].endByte = r.topLevelNodes[1].endByte = 62; } // inside the emoji
  ]) {
    const file = fixture('test_π.py');
    change(file.report);
    assert.throws(() => scan(file), invalid);
  }
  const file = fixture('test_unit.py');
  assert.throws(() => scan(file, file), invalid);
  assert.throws(() => scan(...Array(33).fill(file)), invalid);
  file.report.dependencies[0].importedMembers[0].alias = 'Other';
  assert.throws(() => scan(file), invalid);
  file.source[0] = 0;
  assert.throws(() => scan(file), invalid);
});

test('a result above the aggregate budget withholds even previously collected files', () => {
  // Synthetic boundary data only, no attestations or execution results.
  const {report} = fixture('test_π.py');
  let text = '# π📦\r\nimport pytest as pt\r\n';
  const nodes = [report.topLevelNodes[0]], symbols = [];
  for (let i = 0; i < 256; i++) {
    const name = 'test_' + i, line = 'def ' + name + '(): pass';
    const startByte = Buffer.byteLength(text);
    const location = {startByte, endByte: startByte + line.length, startLine: i + 3, endLine: i + 3};
    const id = (kind, label) => createHash('sha256').update(JSON.stringify(
      [report.sourcePath, kind, label, startByte, location.endByte])).digest('hex');
    nodes.push({...report.topLevelNodes[1], ...location, nodeId: id('FunctionDef', 'FunctionDef')});
    symbols.push({...report.symbols[0], name, ...location, symbolId: id('function', name)});
    text += line + '\n';
  }
  const source = Buffer.from(text);
  report.sourceBytes = source.length;
  report.sourceSha256 = report.parserEvidence.sourceSha256 = createHash('sha256').update(source).digest('hex');
  report.topLevelNodes = report.parserEvidence.topLevelNodes = nodes;
  report.symbols = symbols.map(s => ({...s, sourceSha256: report.sourceSha256}));
  report.coverage.topLevelNodes = nodes.length;
  report.coverage.symbols = symbols.length;
  const file = {source, report};
  assert.equal(scan(file).files[0].tests.length, 256);
  const result = scan(fixture('test_unit.py'), file);
  assert.equal(result.status, 'TRUNCATED');
  assert.deepEqual(result.files, []);
});

test('reviewed projection rejects cancellation, denied capacity and rejected bundles', async () => {
  const observation = {profileId: 'isolated-python-3.12.8-ast', revisionSha256};
  const runtime = {readBundle: async () => ({}), verifyStored: async () => false};
  const files = [{source: fixture('test_unit.py').source, observation, runtime}];
  const request = {files, revisionSha256, checkCapacity: async () => true};
  await assert.rejects(discoverReviewedPythonTests({...request, signal: AbortSignal.abort()}), {name: 'AbortError'});
  await assert.rejects(discoverReviewedPythonTests({...request, checkCapacity: async () => false}), invalid);
  await assert.rejects(discoverReviewedPythonTests(request), invalid);
});

test('Python discovery maps only to a partial framework observation', () => {
  const [python] = languageRequirementTrace({languageId: 'python'}).languages;
  const [row] = python.requirements.filter(r => r.evidence.some(e => e.profileId === 'python-static-test-declarations'));
  assert.equal(row.id, 'LANG-12');
  assert.equal(row.status, 'PARTIALLY_IMPLEMENTED');
});
