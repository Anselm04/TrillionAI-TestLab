import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rename, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {reviewPythonImports} from '../src/python-import-review.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const scope = {tenantId: 'tenant-a', runId: 'run-a', revisionSha256: hash('revision'), policySha256: hash('policy')};
const sources = {
  'consumer.py': 'from provider import choose as first\nfirst()\nfrom provider import absent\n',
  'provider.py': 'def choose():\n    return 1\nfrom missing import fallback\n'
};

// Model normalized adapter observations. Capture and verify actual source bytes
// so even two agreeing reports and a freshly sealed bundle can be contradicted.
function observation({path, sha256: sourceSha256, bytes}, nested) {
  const language = 'python', languageVersion = '3.12.8', parseStatus = 'PARSED';
  const analyzerSha256 = hash('analyzer'), runtimeSha256 = hash('runtime'), grammarSha256 = hash('grammar');
  const toolchain = {analyzerId: 'testlab-python-ast', analyzerVersion: '0.1.0', analyzerSha256,
    runtimeSha256, grammarId: 'cpython-peg-python', grammarVersion: languageVersion, grammarSha256};
  const sourceFile = {path, sourceSha256, bytes, language, languageVersion, parseStatus, frameworks: [], toolchain};
  const topLevelNodes = [], symbols = [], references = [], dependencies = [];
  const id = (kind, name, range) => hash(JSON.stringify([path, kind, name, range.startByte, range.endByte]));
  function node(kind, startByte, endByte, startLine, endLine = startLine) {
    const range = {startByte, endByte, startLine, endLine};
    topLevelNodes.push({nodeId: id(kind, kind, range), kind, ...range});
    return range;
  }
  function fromImport(requested, name, alias, range) {
    dependencies.push({dependencyId: id('PYTHON_IMPORT', requested, range), fromPath: path, toPath: null,
      kind: 'PYTHON_IMPORT', status: 'UNRESOLVED', requested, importedMembers: [{name, alias}], ...range,
      unresolvedReason: 'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED'});
  }
  function declaration(name, range) {
    symbols.push({symbolId: id('function', name, range), name, kind: 'function',
      path, sourceSha256, ...range, scopeId: null, exported: true, visibilityBasis: 'PYTHON_PUBLIC_NAME_CONVENTION'});
  }
  let astNodesVisited;
  if (path === 'consumer.py' && nested) {
    astNodesVisited = 5;
    declaration('delayed', node('FunctionDef', 0, 55, 1, 2));
    fromImport('provider', 'choose', 'first', {startByte: 19, endByte: 55, startLine: 2, endLine: 2});
  } else if (path === 'consumer.py') {
    astNodesVisited = 9;
    fromImport('provider', 'choose', 'first', node('ImportFrom', 0, 36, 1));
    const read = {...node('Expr', 37, 44, 2), endByte: 42};
    references.push({referenceId: id('NAME_READ', 'first', read), name: 'first', kind: 'NAME_READ',
      path, sourceSha256, ...read, resolution: 'UNRESOLVED', targetSymbolIds: [],
      unresolvedReason: 'PYTHON_LEXICAL_AND_DYNAMIC_BINDING_ANALYSIS_NOT_QUALIFIED'});
    fromImport('provider', 'absent', null, node('ImportFrom', 45, 72, 3));
  } else {
    astNodesVisited = 7;
    declaration('choose', node('FunctionDef', 0, 26, 1, 2));
    fromImport('missing', 'fallback', null, node('ImportFrom', 27, 55, 3));
  }
  const parserEvidence = {schemaVersion: 1, revisionSha256: scope.revisionSha256, sourcePath: path,
    sourceSha256, language, languageVersion, analyzerSha256, runtimeSha256, grammarSha256, topLevelNodes};
  const coverage = {truncated: false, astNodesVisited,
    topLevelNodes: topLevelNodes.length, symbols: symbols.length, references: references.length, dependencies: dependencies.length};
  return {executionReportId: 'original-' + path, parseStatus, parserEvidence, sourceFile, diagnostics: [], coverage,
    symbols, references, dependencies, completedCapabilities: ['AST', 'SYMBOLS', 'REFERENCES', 'IMPORTS']};
}

function seal(inventoryEntries, observations) {
  const inventoryDigest = hash(scope.revisionSha256 + '\n' + inventoryEntries.map(row => JSON.stringify(row) + '\n').join(''));
  const bundle = createSemanticEvidenceBundle({schemaVersion: 3, ...scope, inventoryEntries, inventoryDigest,
    sourceFiles: observations.map(file => file.sourceFile), completedCapabilities: observations[0].completedCapabilities,
    symbols: observations.flatMap(file => file.symbols), references: observations.flatMap(file => file.references),
    dependencies: observations.flatMap(file => file.dependencies)});
  return {bundle, expected: {...scope, inventoryDigest, bundleSha256: bundle.bundleSha256}};
}

function replayFrom(observations, texts = sources) {
  const reports = structuredClone(observations);
  return async ({path, sourceBytes, revisionSha256}) => {
    assert.equal(revisionSha256, scope.revisionSha256);
    assert.deepEqual(sourceBytes, Buffer.from(texts[path]));
    const result = structuredClone(reports.find(file => file.sourceFile.path === path));
    return {...result, executionReportId: 'replay-' + path};
  };
}

async function fixture(t, {nested = false} = {}) {
  const root = await mkdtemp(join(tmpdir(), 'python-import-review-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const store = new HcieSourceStore(join(root, 'store'));
  const inventoryEntries = [];
  const texts = {...sources};
  if (nested) texts['consumer.py'] = 'def delayed():\n    from provider import choose as first\n';
  for (const [path, text] of Object.entries(texts)) {
    const file = join(root, path);
    await writeFile(file, text, {mode: 0o400});
    inventoryEntries.push({path, ...await store.capture(file), status: 'INDEXED', reason: null});
    await rm(file);
  }
  const observations = inventoryEntries.map(entry => observation(entry, nested));
  return {...seal(inventoryEntries, observations), store, observations, reviewerId: 'fixture-reviewer',
    checkCapacity: async () => true, replay: replayFrom(observations, texts)};
}

async function incomplete(options, message) {
  const result = await reviewPythonImports(options);
  assert.equal(result.status, 'INCOMPLETE', message);
  assert.deepEqual(result.members, [], message);
  assert.equal(result.executed, false, message);
  assert.equal(result.runtimeResolution, 'NOT_EVALUATED', message);
}

test('review retains unresolved imports and reports candidates in path and source order', async t => {
  const options = await fixture(t);
  const [consumer, provider] = options.observations;
  const calls = [];
  const controller = new AbortController();
  const result = await reviewPythonImports({...options, observations: [provider, consumer], signal: controller.signal,
    async replay(input) {
      calls.push(input.path);
      assert.equal(input.signal, controller.signal);
      return options.replay(input);
    }});
  assert.equal(result.status, 'DECLARATION_CANDIDATES_REVIEWED');
  assert.deepEqual(calls.sort(), Object.keys(sources));
  assert.equal(result.executed, false);
  assert.equal(result.runtimeResolution, 'NOT_EVALUATED');
  assert.equal(result.reviewerId, options.reviewerId);
  assert.match(result.reviewerDefinitionSha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(result.replays, Object.keys(sources).map(path =>
    ({path, originalReportId: 'original-' + path, replayReportId: 'replay-' + path})));
  assert.deepEqual(result.members[0].range, {startByte: 0, endByte: 36, startLine: 1, endLine: 1});
  const {sourceReview} = result;
  assert.equal(sourceReview.verifiedFiles, 2);
  assert.equal(sourceReview.verifiedBytes, 129);
  assert.equal(sourceReview.verifiedPythonImports, 3);
  assert.equal(sourceReview.verifiedSymbols, 1);
  assert.equal(sourceReview.verifiedReferences, 1);
  assert.equal(sourceReview.coverage.unresolvedReferences, 1);
  assert.equal(sourceReview.coverage.unresolvedDependencies, 3);
  assert.equal(sourceReview.resolutionVerified, false);
  assert.equal(sourceReview.semanticCompletenessVerified, false);
  for (const [key, value] of Object.entries(options.expected)) assert.equal(sourceReview[key], value);
  assert.deepEqual(result.members.map(({fromPath, toPath, name, localName, dependencyId, status, symbolId}) =>
    [fromPath, toPath, name, localName, dependencyId, status, symbolId]), [
    ['consumer.py', 'provider.py', 'choose', 'first', consumer.dependencies[0].dependencyId,
      'DECLARATION_CANDIDATE', provider.symbols[0].symbolId],
    ['consumer.py', 'provider.py', 'absent', 'absent', consumer.dependencies[1].dependencyId, 'NO_DIRECT_DECLARATION', null],
    ['provider.py', null, 'fallback', 'fallback', provider.dependencies[0].dependencyId, 'MODULE_UNRESOLVED', null]
  ]);
  assert.deepEqual((await reviewPythonImports(options)).members, result.members);
  const observations = structuredClone(options.observations);
  observations[0].dependencies.reverse();
  const reordered = await reviewPythonImports({...options, observations, replay: replayFrom(observations)});
  assert.deepEqual(reordered.members, result.members);
  assert.match(result.candidateSha256, /^[0-9a-f]{64}$/);
  assert.equal(reordered.candidateSha256, result.candidateSha256);
  const repeated = await reviewPythonImports({...options, async replay(input) {
    return {...await options.replay(input), executionReportId: 'fresh-' + input.path};
  }});
  assert.notDeepEqual(repeated.replays, result.replays);
  assert.equal(repeated.candidateSha256, result.candidateSha256);
  const bundle = structuredClone(options.bundle);
  for (const file of bundle.sourceFiles) {
    file.toolchain = Object.fromEntries(Object.entries(file.toolchain).reverse());
  }
  assert.equal((await reviewPythonImports({...options, bundle})).candidateSha256, result.candidateSha256);
});

test('a function-local import cannot claim a top-level declaration candidate', async t => {
  const options = await fixture(t, {nested: true});
  const result = await reviewPythonImports(options);
  assert.equal(result.status, 'DECLARATION_CANDIDATES_REVIEWED');
  const [member] = result.members;
  assert.equal(member.name, 'choose');
  assert.equal(member.toPath, 'provider.py');
  assert.equal(member.status, 'NON_TOP_LEVEL_IMPORT_UNRESOLVED');
  assert.equal(member.symbolId, null);
});

test('review requires every external scope pin and an intact combined bundle before replay', async t => {
  const options = await fixture(t);
  let calls = 0;
  const replay = input => { calls++; return options.replay(input); };
  for (const key of Object.keys(options.expected)) {
    for (const value of [undefined, hash('different')]) {
      await incomplete({...options, replay, expected: {...options.expected, [key]: value}}, key);
    }
  }
  const bundle = structuredClone(options.bundle);
  bundle.coverage.parsedFiles--;
  await incomplete({...options, replay, bundle});
  for (const key of ['store', 'reviewerId', 'checkCapacity', 'replay', 'observations']) {
    await incomplete({...options, replay, [key]: undefined}, key);
  }
  assert.equal(calls, 0);
});

test('missing, duplicated and stale observations cannot authorize a partial set', async t => {
  const options = await fixture(t);
  const [consumer, provider] = options.observations;
  for (const observations of [[], [consumer], [provider], [consumer, consumer], [consumer, provider, provider]]) {
    await incomplete({...options, observations});
  }
  for (const key of ['revisionSha256', 'sourceSha256', 'sourcePath', 'analyzerSha256', 'runtimeSha256', 'grammarSha256']) {
    const observations = structuredClone(options.observations);
    observations[1].parserEvidence[key] = key === 'sourcePath' ? 'consumer.py' : hash('stale');
    await incomplete({...options, observations, replay: replayFrom(observations)}, key);
  }
  await incomplete({...options, sourceRoot: 'other'});
  const object = join(await options.store.root(), provider.sourceFile.sourceSha256);
  await rm(object);
  await incomplete(options);
  await writeFile(object, Buffer.alloc(provider.sourceFile.bytes), {mode: 0o400});
  await incomplete(options);
});

test('matching reports must agree with the combined bundle and with the captured import alias', async t => {
  const options = await fixture(t);
  const observations = structuredClone(options.observations);
  observations[0].dependencies[0].importedMembers[0].alias = 'other';
  const changed = {...options, observations, replay: replayFrom(observations)};
  await incomplete(changed);
  const resealed = seal(options.bundle.inventoryEntries, observations);
  assert.notEqual(resealed.bundle.bundleSha256, options.bundle.bundleSha256);
  await incomplete({...changed, ...resealed});
  // Omitting a declaration contradicts the bundle even when all remaining
  // ranges match the source and both reports agree on their counts.
  const omitted = structuredClone(options.observations);
  omitted[1].symbols = [];
  omitted[1].coverage.symbols = 0;
  await incomplete({...options, observations: omitted, replay: replayFrom(omitted)});
});

test('the aggregate seal cannot substitute for per-file ownership or a common toolchain', async t => {
  const options = await fixture(t);
  const inventory = options.bundle.inventoryEntries;
  for (const key of ['symbols', 'references', 'dependencies']) {
    const observations = structuredClone(options.observations);
    const [consumer, provider] = observations;
    [consumer[key], provider[key]] = [provider[key], consumer[key]];
    for (const file of observations) file.coverage[key] = file[key].length;
    assert.equal(seal(inventory, observations).bundle.bundleSha256, options.bundle.bundleSha256);
    await incomplete({...options, observations, replay: replayFrom(observations)}, key);
  }
  const observations = structuredClone(options.observations);
  observations[1].sourceFile.toolchain.runtimeSha256 = hash('different-runtime');
  observations[1].parserEvidence.runtimeSha256 = hash('different-runtime');
  await incomplete({...options, ...seal(inventory, observations), observations, replay: replayFrom(observations)});
});

test('replacing an already reviewed object during the final replay invalidates the whole result', async t => {
  const options = await fixture(t);
  const root = await options.store.root();
  let replaced = false;
  await incomplete({...options, async replay(input) {
    const report = await options.replay(input);
    if (input.path === 'provider.py') {
      const replacement = join(root, 'replacement');
      await writeFile(replacement, sources['consumer.py'], {mode: 0o400});
      await rename(replacement, join(root, options.observations[0].sourceFile.sourceSha256));
      replaced = true;
    }
    return report;
  }});
  assert.equal(replaced, true);
});

test('every original and replay report ID must be distinct across both files', async t => {
  const options = await fixture(t);
  const [consumer, provider] = options.observations;
  await incomplete({...options, observations: [consumer, {...provider, executionReportId: consumer.executionReportId}]});
  for (const executionReportId of [null, consumer.executionReportId, provider.executionReportId, 'replay-provider.py']) {
    await incomplete({...options, async replay(input) {
      const report = await options.replay(input);
      if (input.path === 'consumer.py') report.executionReportId = executionReportId;
      return report;
    }}, String(executionReportId));
  }
});

test('contradictory counts, incomplete reports and missing capabilities fail even when reproduced', async t => {
  const options = await fixture(t);
  for (const [label, change] of [
    ['truncated', file => { file.coverage.truncated = true; }],
    ['diagnostic', file => { file.diagnostics.push({code: 'SYNTAX_ERROR'}); }],
    ['partial', file => { file.parseStatus = 'PARTIAL'; }],
    ['fractional count', file => { file.coverage.astNodesVisited = 8.5; }],
    ['node count', file => { file.coverage.topLevelNodes--; }],
    ['dependency count', file => { file.coverage.dependencies++; }],
    ['symbol count', file => { file.coverage.symbols++; }],
    ['reference count', file => { file.coverage.references--; }]
  ]) {
    const observations = structuredClone(options.observations);
    change(observations[0]);
    await incomplete({...options, observations, replay: replayFrom(observations)}, label);
  }
  for (const capability of ['AST', 'SYMBOLS', 'IMPORTS']) {
    const observations = structuredClone(options.observations);
    for (const file of observations) file.completedCapabilities = file.completedCapabilities.filter(c => c !== capability);
    await incomplete({...options, ...seal(options.bundle.inventoryEntries, observations),
      observations, replay: replayFrom(observations)}, capability);
  }
});

test('a changed replay is rejected even for fields outside the canonical bundle', async t => {
  const options = await fixture(t);
  for (const [label, change] of [
    ['alias', file => { file.dependencies[0].importedMembers[0].alias = 'other'; }],
    ['reference', file => { file.references[0].unresolvedReason = 'OTHER_REASON'; }],
    ['node span', file => { file.parserEvidence.topLevelNodes[0].endByte--; }],
    ['import order', file => { file.dependencies.reverse(); }],
    ['AST count', file => { file.coverage.astNodesVisited++; }],
    ['runtime', file => { file.sourceFile.toolchain.runtimeSha256 = hash('other'); }]
  ]) {
    let changed = false;
    await incomplete({...options, async replay(input) {
      const report = await options.replay(input);
      if (input.path === 'consumer.py') {
        change(report);
        changed = true;
      }
      return report;
    }}, label);
    assert.equal(changed, true, label);
  }
});

test('aborted or unavailable reviews do not start a replay', async t => {
  const options = await fixture(t);
  const controller = new AbortController();
  let calls = 0;
  const replay = input => { calls++; return options.replay(input); };
  await incomplete({...options, replay, signal: AbortSignal.abort()});
  await incomplete({...options, replay, checkCapacity: async () => false});
  await incomplete({...options, replay, checkCapacity: async () => { throw Error('unavailable'); }});
  await incomplete({...options, replay, signal: controller.signal, checkCapacity: async () => {
    controller.abort();
    return true;
  }});
  assert.equal(calls, 0);
});

test('a late abort, capacity loss or failed second file discards all candidates', async t => {
  const options = await fixture(t);
  for (const failure of ['abort', 'capacity', 'exception']) {
    let calls = 0;
    const controller = new AbortController();
    await incomplete({...options, signal: controller.signal,
      checkCapacity: async () => failure !== 'capacity' || calls === 0,
      async replay(input) {
        const report = await options.replay(input);
        calls++;
        if (calls === 2 && failure === 'abort') controller.abort();
        if (calls === 2 && failure === 'exception') throw Error('worker failed');
        return report;
      }}, failure);
    assert.equal(calls, failure === 'capacity' ? 1 : 2, failure);
  }
});
