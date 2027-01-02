import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {assessPythonReviewFreshness, joinPythonImportOccurrences, reviewPythonImports} from '../src/python-import-review.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';
import {analyzeSubmittedDependencies, compareSubmittedDependencyImpact} from '../src/submitted-dependency-impact.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const scope = {tenantId: 'tenant-a', runId: 'run-a', revisionSha256: hash('revision'), policySha256: hash('policy')};
const provider = 'def choose():\n    return 1\n';

function locate(text, phrase, from = 0) {
  const startByte = text.indexOf(phrase, from);
  assert.ok(startByte >= from, phrase);
  const startLine = text.slice(0, startByte).split('\n').length;
  const endLine = text.slice(0, startByte + phrase.length - 1).split('\n').length;
  return {startByte, endByte: startByte + phrase.length, startLine, endLine};
}

function observation(path, text, spec) {
  const sourceSha256 = hash(text);
  const bytes = Buffer.byteLength(text);
  const language = 'python', languageVersion = '3.12.8', parseStatus = 'PARSED';
  const analyzerSha256 = hash('analyzer'), runtimeSha256 = hash('runtime'), grammarSha256 = hash('grammar');
  const toolchain = {analyzerId: 'testlab-python-ast', analyzerVersion: '0.1.0', analyzerSha256,
    runtimeSha256, grammarId: 'cpython-peg-python', grammarVersion: languageVersion, grammarSha256};
  const sourceFile = {path, sourceSha256, bytes, language, languageVersion, parseStatus, frameworks: [], toolchain};
  const id = (kind, name, range) => hash(JSON.stringify([path, kind, name, range.startByte, range.endByte]));
  const topLevelNodes = [], symbols = [], references = [], dependencies = [];
  for (const node of spec.nodes ?? []) {
    topLevelNodes.push({nodeId: id(node.kind, node.kind, node), kind: node.kind, ...node});
  }
  for (const edge of spec.imports ?? []) {
    const range = {startByte: edge.startByte, endByte: edge.endByte, startLine: edge.startLine, endLine: edge.endLine};
    dependencies.push({dependencyId: id('PYTHON_IMPORT', edge.requested, range), fromPath: path, toPath: null,
      kind: 'PYTHON_IMPORT', status: 'UNRESOLVED', requested: edge.requested,
      importedMembers: [{name: edge.name, alias: edge.alias}], ...range,
      unresolvedReason: 'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED'});
    if (edge.topLevel !== false) {
      topLevelNodes.push({nodeId: id('ImportFrom', edge.requested, range), kind: 'ImportFrom', ...range});
    }
  }
  for (const name of spec.declarations ?? []) {
    const range = locate(text, name.phrase);
    symbols.push({symbolId: id(name.kind, name.name, range), name: name.name, kind: name.kind,
      path, sourceSha256, ...range, scopeId: null, exported: true, visibilityBasis: 'PYTHON_PUBLIC_NAME_CONVENTION'});
    topLevelNodes.push({nodeId: id(name.kind, name.name, range), kind: name.kind === 'class' ? 'ClassDef' : 'FunctionDef', ...range});
  }
  for (const read of spec.reads ?? []) {
    const hit = locate(text, read.phrase, read.from ?? 0);
    const offset = read.phrase.indexOf(read.name);
    assert.ok(offset >= 0, read.phrase);
    const nameRange = {
      startByte: hit.startByte + offset, endByte: hit.startByte + offset + read.name.length,
      startLine: hit.startLine, endLine: hit.startLine,
    };
    references.push({referenceId: id('NAME_READ', read.name, nameRange), name: read.name, kind: 'NAME_READ',
      path, sourceSha256, ...nameRange, resolution: 'UNRESOLVED', targetSymbolIds: [],
      unresolvedReason: 'PYTHON_LEXICAL_AND_DYNAMIC_BINDING_ANALYSIS_NOT_QUALIFIED'});
  }
  const parserEvidence = {schemaVersion: 1, revisionSha256: scope.revisionSha256, sourcePath: path,
    sourceSha256, language, languageVersion, analyzerSha256, runtimeSha256, grammarSha256, topLevelNodes};
  const coverage = {truncated: false, astNodesVisited: 4 + topLevelNodes.length + references.length,
    topLevelNodes: topLevelNodes.length, symbols: symbols.length, references: references.length, dependencies: dependencies.length};
  return {executionReportId: 'original-' + path, parseStatus, parserEvidence, sourceFile, diagnostics: [], coverage,
    symbols, references, dependencies, completedCapabilities: ['AST', 'SYMBOLS', 'REFERENCES', 'IMPORTS']};
}

async function reviewed(t, texts, specs) {
  const root = await mkdtemp(join(tmpdir(), 'python-occurrences-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const store = new HcieSourceStore(join(root, 'store'));
  const inventoryEntries = [];
  for (const [path, text] of Object.entries(texts)) {
    const file = join(root, path);
    await writeFile(file, text, {mode: 0o400});
    inventoryEntries.push({path, ...await store.capture(file), status: 'INDEXED', reason: null});
    await rm(file);
  }
  const observations = inventoryEntries.map(entry => observation(entry.path, texts[entry.path], specs[entry.path]));
  const inventoryDigest = hash(scope.revisionSha256 + '\n' + inventoryEntries.map(row => JSON.stringify(row) + '\n').join(''));
  const bundle = createSemanticEvidenceBundle({schemaVersion: 3, ...scope, inventoryEntries, inventoryDigest,
    sourceFiles: observations.map(file => file.sourceFile), completedCapabilities: observations[0].completedCapabilities,
    symbols: observations.flatMap(file => file.symbols), references: observations.flatMap(file => file.references),
    dependencies: observations.flatMap(file => file.dependencies)});
  const reports = structuredClone(observations);
  const result = await reviewPythonImports({
    bundle, expected: {...scope, inventoryDigest, bundleSha256: bundle.bundleSha256}, store, observations,
    reviewerId: 'fixture-reviewer', checkCapacity: async () => true,
    replay: async ({path, sourceBytes, revisionSha256}) => {
      assert.equal(revisionSha256, scope.revisionSha256);
      assert.deepEqual(sourceBytes, Buffer.from(texts[path]));
      return {...structuredClone(reports.find(file => file.sourceFile.path === path)), executionReportId: 'replay-' + path};
    },
  });
  assert.equal(result.status, 'DECLARATION_CANDIDATES_REVIEWED');
  assert.equal(result.executed, false);
  assert.equal(result.runtimeResolution, 'NOT_EVALUATED');
  return {result, texts};
}

function lexicalFile(path, text, {loads, assignments = [], conditional = []}) {
  return {
    path, revisionSha256: scope.revisionSha256,
    loads: loads.map(phrase => ({...locate(text, phrase.nameAt, phrase.from ?? 0), name: phrase.name, scopeName: phrase.scopeName, scopeLine: phrase.scopeLine})),
    assignments: assignments.map(phrase => ({...locate(text, phrase.nameAt, phrase.from ?? 0), name: phrase.name, scopeName: phrase.scopeName, scopeLine: phrase.scopeLine})),
    conditionalImportRanges: conditional.map(phrase => locate(text, phrase)),
  };
}

test('an alias read joins once and the read after local reassignment stays unresolved', async t => {
  const consumer = 'from provider import choose as first\nfirst()\nfirst = 2\nfirst\n';
  const texts = {'consumer.py': consumer, 'provider.py': provider};
  const importRange = locate(consumer, 'from provider import choose as first');
  const {result} = await reviewed(t, texts, {
    'consumer.py': {imports: [{...importRange, requested: 'provider', name: 'choose', alias: 'first'}],
      reads: [{phrase: 'first()', name: 'first'}, {phrase: 'first', name: 'first', from: consumer.lastIndexOf('\nfirst\n') + 1}]},
    'provider.py': {declarations: [{name: 'choose', kind: 'function', phrase: 'def choose():\n    return 1'}]},
  });
  const second = consumer.lastIndexOf('first');
  const joined = joinPythonImportOccurrences({review: result, lexical: [lexicalFile('consumer.py', consumer, {
    loads: [
      {name: 'first', nameAt: 'first()', scopeName: '<module>', scopeLine: 1},
      {name: 'first', nameAt: 'first', from: second, scopeName: '<module>', scopeLine: 1},
    ],
    assignments: [{name: 'first', nameAt: 'first = 2', scopeName: '<module>', scopeLine: 1}],
  })]});
  assert.equal(joined.status, 'OCCURRENCES_CLASSIFIED');
  assert.equal(joined.executed, false);
  assert.equal(joined.runtimeResolution, 'NOT_EVALUATED');
  assert.equal(joined.cacheReuseAuthorized, false);
  assert.deepEqual(joined.reads.map(read => [read.startByte, read.status, read.symbolId !== null]), [
    [consumer.indexOf('first()'), 'SAME_SCOPE_OCCURRENCE_CANDIDATE', true],
    [second, 'OCCURRENCE_AFTER_ASSIGNMENT_UNRESOLVED', false],
  ]);
  assert.equal(joined.reads[0].symbolId, result.members[0].symbolId);
  assert.equal(joined.reads[1].symbolId, null);
  const again = joinPythonImportOccurrences({review: result, lexical: [lexicalFile('consumer.py', consumer, {
    loads: [
      {name: 'first', nameAt: 'first', from: second, scopeName: '<module>', scopeLine: 1},
      {name: 'first', nameAt: 'first()', scopeName: '<module>', scopeLine: 1},
    ],
    assignments: [{name: 'first', nameAt: 'first = 2', scopeName: '<module>', scopeLine: 1}],
  })]});
  assert.equal(again.occurrenceSha256, joined.occurrenceSha256);
});

test('function-local shadowing does not receive the module import candidate', async t => {
  const consumer = 'from provider import choose as first\ndef wrapped():\n    first = 3\n    return first\nfirst()\n';
  const texts = {'consumer.py': consumer, 'provider.py': provider};
  const importRange = locate(consumer, 'from provider import choose as first');
  const {result} = await reviewed(t, texts, {
    'consumer.py': {imports: [{...importRange, requested: 'provider', name: 'choose', alias: 'first'}],
      reads: [{phrase: 'return first', name: 'first'}, {phrase: 'first()', name: 'first'}]},
    'provider.py': {declarations: [{name: 'choose', kind: 'function', phrase: 'def choose():\n    return 1'}]},
  });
  const joined = joinPythonImportOccurrences({review: result, lexical: [lexicalFile('consumer.py', consumer, {
    loads: [
      {name: 'first', nameAt: 'return first', scopeName: 'wrapped', scopeLine: 2},
      {name: 'first', nameAt: 'first()', scopeName: '<module>', scopeLine: 1},
    ],
    assignments: [{name: 'first', nameAt: 'first = 3', scopeName: 'wrapped', scopeLine: 2}],
  })]});
  assert.deepEqual(joined.reads.map(read => read.status), [
    'DIFFERENT_SCOPE_UNRESOLVED', 'SAME_SCOPE_OCCURRENCE_CANDIDATE',
  ]);
  assert.equal(joined.reads[0].symbolId, null);
  assert.equal(joined.reads[1].symbolId, result.members[0].symbolId);
  assert.equal(joined.cacheReuseAuthorized, false);
});

test('a conditional import cannot be promoted to a resolved binding', async t => {
  const consumer = 'if flag:\n    from provider import choose as other\nother\n';
  const texts = {'consumer.py': consumer, 'provider.py': provider};
  const importRange = locate(consumer, 'from provider import choose as other');
  const {result} = await reviewed(t, texts, {
    'consumer.py': {
      nodes: [{kind: 'If', ...locate(consumer, 'if flag:')}],
      imports: [{...importRange, requested: 'provider', name: 'choose', alias: 'other', topLevel: false}],
      reads: [{phrase: 'other', name: 'other', from: consumer.lastIndexOf('\nother') + 1}],
    },
    'provider.py': {declarations: [{name: 'choose', kind: 'function', phrase: 'def choose():\n    return 1'}]},
  });
  assert.equal(result.members[0].status, 'NON_TOP_LEVEL_IMPORT_UNRESOLVED');
  assert.equal(result.members[0].symbolId, null);
  const joined = joinPythonImportOccurrences({review: result, lexical: [lexicalFile('consumer.py', consumer, {
    loads: [{name: 'other', nameAt: 'other', from: consumer.lastIndexOf('\nother') + 1, scopeName: '<module>', scopeLine: 1}],
    conditional: ['if flag:'],
  })]});
  assert.equal(joined.reads[0].status, 'CONDITIONAL_OR_NESTED_IMPORT_UNRESOLVED');
  assert.equal(joined.reads[0].symbolId, null);
  assert.equal(joined.runtimeResolution, 'NOT_EVALUATED');
});

test('ambiguous declarations stay unresolved and malformed lexical input fails closed', async t => {
  const review = {
    schemaVersion: 1, scope: 'SUBMITTED_IMPORT_DECLARATION_CANDIDATES', status: 'DECLARATION_CANDIDATES_REVIEWED',
    executed: false, runtimeResolution: 'NOT_EVALUATED', revisionSha256: scope.revisionSha256,
    candidateSha256: hash('candidates'), members: [
      {fromPath: 'consumer.py', toPath: 'provider.py', localName: 'first', status: 'AMBIGUOUS_DECLARATION',
        symbolId: null, dependencyId: 'edge', memberIndex: 0, range: {startByte: 0, endByte: 10}},
    ],
  };
  const lexical = [{path: 'consumer.py', revisionSha256: scope.revisionSha256, assignments: [], conditionalImportRanges: [],
    loads: [{name: 'first', startByte: 20, endByte: 25, scopeName: '<module>', scopeLine: 1}]}];
  const joined = joinPythonImportOccurrences({review, lexical});
  assert.equal(joined.reads[0].status, 'AMBIGUOUS_BINDING_UNRESOLVED');
  assert.equal(joined.reads[0].symbolId, null);
  lexical[0].loads.push(lexical[0].loads[0]);
  assert.equal(joinPythonImportOccurrences({review, lexical}).status, 'INCOMPLETE');
});

test('changing the provider invalidates the client through the declared dependency graph', () => {
  function snapshot(label, body) {
    const revisionSha256 = hash(label);
    const rows = [['consumer.py', 'import provider\n'], ['provider.py', body]];
    return {
      revisionSha256,
      inventory: rows.map(([path, text]) => ({path, sourceSha256: hash(text)})),
      python: {files: rows.map(([path, text]) => {
        const sourceSha256 = hash(text);
        return {
          sourceFile: {path, language: 'python', sourceSha256}, parseStatus: 'PARSED', coverage: {truncated: false},
          parserEvidence: {revisionSha256, sourcePath: path, sourceSha256},
          dependencies: path === 'consumer.py' ? [{kind: 'PYTHON_IMPORT', dependencyId: 'provider-edge', fromPath: path, requested: 'provider'}] : [],
        };
      })},
    };
  }
  const before = snapshot('baseline', 'def choose():\n    return 1\n');
  const after = snapshot('renamed', 'def renamed():\n    return 1\n');
  const impact = compareSubmittedDependencyImpact(before, after);
  assert.equal(impact.cacheReuseAuthorized, false);
  assert.equal(impact.productionReady, false);
  assert.equal(impact.deploymentAuthorized, false);
  assert.ok(impact.recheck.includes('consumer.py'));
  assert.ok(impact.changed.includes('provider.py'));
  const review = {
    status: 'DECLARATION_CANDIDATES_REVIEWED',
    members: [{fromPath: 'consumer.py', toPath: 'provider.py', localName: 'choose', status: 'DECLARATION_CANDIDATE'}],
  };
  const freshness = assessPythonReviewFreshness({review, impact});
  assert.equal(freshness.status, 'PROVIDER_OBSERVATION_STALE');
  assert.deepEqual(freshness.stale, ['consumer.py', 'provider.py']);
  assert.equal(freshness.cacheReuseAuthorized, false);
  assert.equal(freshness.executed, false);
  assert.equal(freshness.runtimeResolution, 'NOT_EVALUATED');
  const untouched = compareSubmittedDependencyImpact(before, snapshot('copy', 'def choose():\n    return 1\n'));
  assert.equal(analyzeSubmittedDependencies(before).status, 'DECLARATIONS_RECORDED');
  const fresh = assessPythonReviewFreshness({review, impact: untouched});
  assert.equal(fresh.status, 'NO_DECLARED_DEPENDENCY_IMPACT');
  assert.deepEqual(fresh.stale, []);
  assert.equal(fresh.cacheReuseAuthorized, false);
});
