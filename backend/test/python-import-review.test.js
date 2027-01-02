import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rename, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {assessPythonReviewFreshness, reviewPythonImports} from '../src/python-import-review.js';
import {createSemanticEvidenceBundle} from '../src/semantic-evidence.js';
import {compareSubmittedDependencyImpact} from '../src/submitted-dependency-impact.js';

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

function phraseAt(text, phrase, from = 0) {
  const startByte = text.indexOf(phrase, from);
  assert.ok(startByte >= from, phrase);
  const startLine = text.slice(0, startByte).split('\n').length;
  const endLine = text.slice(0, startByte + phrase.length - 1).split('\n').length;
  return {startByte, endByte: startByte + phrase.length, startLine, endLine};
}

test('alias reassignment, function shadowing and a conditional import stay unresolved', async t => {
  const consumer = [
    'from provider import choose as first',
    'first()',
    'first = 2',
    'first',
    'def wrapped():',
    '    first = 3',
    '    return first',
    'if flag:',
    '    from provider import choose as other',
    'other',
    '',
  ].join('\n');
  const providerText = 'def choose():\n    return 1\n';
  const texts = {'consumer.py': consumer, 'provider.py': providerText};
  const root = await mkdtemp(join(tmpdir(), 'python-import-occurrences-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const store = new HcieSourceStore(join(root, 'store'));
  const inventoryEntries = [];
  for (const [path, text] of Object.entries(texts)) {
    const file = join(root, path);
    await writeFile(file, text, {mode: 0o400});
    inventoryEntries.push({path, ...await store.capture(file), status: 'INDEXED', reason: null});
    await rm(file);
  }
  const topImport = phraseAt(consumer, 'from provider import choose as first');
  const nestedImport = phraseAt(consumer, 'from provider import choose as other');
  const choose = phraseAt(providerText, 'def choose():\n    return 1');
  const reads = [
    {phrase: 'first()', name: 'first'},
    {phrase: 'first', name: 'first', from: consumer.indexOf('\nfirst\n') + 1},
    {phrase: 'return first', name: 'first'},
    {phrase: 'other', name: 'other', from: consumer.lastIndexOf('\nother') + 1},
  ];
  function rangedObservation(path, text, spec) {
    const entry = inventoryEntries.find(row => row.path === path);
    const base = observation(entry, false);
    base.symbols = [];
    base.references = [];
    base.dependencies = [];
    base.parserEvidence.topLevelNodes = [];
    const ident = (kind, name, range) => hash(JSON.stringify([path, kind, name, range.startByte, range.endByte]));
    for (const edge of spec.imports) {
      const range = {startByte: edge.startByte, endByte: edge.endByte, startLine: edge.startLine, endLine: edge.endLine};
      base.dependencies.push({
        dependencyId: ident('PYTHON_IMPORT', edge.requested, range), fromPath: path, toPath: null,
        kind: 'PYTHON_IMPORT', status: 'UNRESOLVED', requested: edge.requested,
        importedMembers: [{name: edge.name, alias: edge.alias}], ...range,
        unresolvedReason: 'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED',
      });
      if (edge.topLevel !== false) {
        base.parserEvidence.topLevelNodes.push({nodeId: ident('ImportFrom', edge.requested, range), kind: 'ImportFrom', ...range});
      }
    }
    for (const symbol of spec.symbols ?? []) {
      base.symbols.push({
        symbolId: ident(symbol.kind, symbol.name, symbol), name: symbol.name, kind: symbol.kind,
        path, sourceSha256: entry.sha256, ...symbol, scopeId: null, exported: true,
        visibilityBasis: 'PYTHON_PUBLIC_NAME_CONVENTION',
      });
      base.parserEvidence.topLevelNodes.push({
        nodeId: ident('FunctionDef', symbol.name, symbol), kind: 'FunctionDef',
        startByte: symbol.startByte, endByte: symbol.endByte, startLine: symbol.startLine, endLine: symbol.endLine,
      });
    }
    for (const read of spec.reads ?? []) {
      const hit = phraseAt(text, read.phrase, read.from ?? 0);
      const offset = read.phrase.indexOf(read.name);
      const nameRange = {
        startByte: hit.startByte + offset, endByte: hit.startByte + offset + read.name.length,
        startLine: hit.startLine, endLine: hit.startLine,
      };
      base.references.push({
        referenceId: ident('NAME_READ', read.name, nameRange), name: read.name, kind: 'NAME_READ',
        path, sourceSha256: entry.sha256, ...nameRange, resolution: 'UNRESOLVED', targetSymbolIds: [],
        unresolvedReason: 'PYTHON_LEXICAL_AND_DYNAMIC_BINDING_ANALYSIS_NOT_QUALIFIED',
      });
    }
    base.coverage = {
      truncated: false,
      astNodesVisited: 4 + base.parserEvidence.topLevelNodes.length + base.references.length,
      topLevelNodes: base.parserEvidence.topLevelNodes.length,
      symbols: base.symbols.length, references: base.references.length, dependencies: base.dependencies.length,
    };
    return base;
  }
  const observations = [
    rangedObservation('consumer.py', consumer, {
      imports: [
        {...topImport, requested: 'provider', name: 'choose', alias: 'first'},
        {...nestedImport, requested: 'provider', name: 'choose', alias: 'other', topLevel: false},
      ],
      reads,
    }),
    rangedObservation('provider.py', providerText, {
      imports: [],
      symbols: [{name: 'choose', kind: 'function', ...choose}],
    }),
  ];
  const sealed = seal(inventoryEntries, observations);
  const reports = structuredClone(observations);
  const lexical = [{
    path: 'consumer.py', revisionSha256: scope.revisionSha256,
    loads: [
      {...phraseAt(consumer, 'first()'), name: 'first', scopeName: '<module>', scopeLine: 1},
      {...phraseAt(consumer, 'first', consumer.indexOf('\nfirst\n') + 1), name: 'first', scopeName: '<module>', scopeLine: 1},
      {...phraseAt(consumer, 'return first'), name: 'first', scopeName: 'wrapped', scopeLine: 5},
      {...phraseAt(consumer, 'other', consumer.lastIndexOf('\nother') + 1), name: 'other', scopeName: '<module>', scopeLine: 1},
    ],
    assignments: [
      {...phraseAt(consumer, 'first = 2'), name: 'first', scopeName: '<module>', scopeLine: 1},
      {...phraseAt(consumer, 'first = 3'), name: 'first', scopeName: 'wrapped', scopeLine: 5},
    ],
    conditionalImportRanges: [phraseAt(consumer, '    from provider import choose as other')],
  }];
  const result = await reviewPythonImports({
    ...sealed, store, observations, reviewerId: 'fixture-reviewer', checkCapacity: async () => true, lexical,
    replay: async ({path, sourceBytes, revisionSha256}) => {
      assert.equal(revisionSha256, scope.revisionSha256);
      assert.deepEqual(sourceBytes, Buffer.from(texts[path]));
      return {...structuredClone(reports.find(file => file.sourceFile.path === path)), executionReportId: 'replay-' + path};
    },
  });
  assert.equal(result.status, 'DECLARATION_CANDIDATES_REVIEWED');
  assert.equal(result.executed, false);
  assert.equal(result.runtimeResolution, 'NOT_EVALUATED');
  assert.equal(result.occurrences.length, 4);
  assert.equal(result.members.find(member => member.localName === 'first').status, 'DECLARATION_CANDIDATE');
  assert.equal(result.members.find(member => member.localName === 'other').status, 'NON_TOP_LEVEL_IMPORT_UNRESOLVED');
  assert.equal(result.members.find(member => member.localName === 'other').symbolId, null);
  assert.deepEqual(result.occurrences.map(read => [read.name, read.status, read.reason, read.symbolId !== null]), [
    ['first', 'SAME_SCOPE_OCCURRENCE_CANDIDATE', null, true],
    ['first', 'OCCURRENCE_AFTER_ASSIGNMENT_UNRESOLVED', 'OCCURRENCE_AFTER_ASSIGNMENT_UNRESOLVED', false],
    ['first', 'DIFFERENT_SCOPE_UNRESOLVED', 'DIFFERENT_SCOPE_UNRESOLVED', false],
    ['other', 'CONDITIONAL_OR_NESTED_IMPORT_UNRESOLVED', 'CONDITIONAL_OR_NESTED_IMPORT_UNRESOLVED', false],
  ]);
  const before = {
    revisionSha256: hash('baseline'),
    inventory: [
      {path: 'consumer.py', sourceSha256: hash('import provider\n')},
      {path: 'provider.py', sourceSha256: hash(providerText)},
    ],
    python: {files: ['consumer.py', 'provider.py'].map(path => {
      const text = path === 'provider.py' ? providerText : 'import provider\n';
      const sourceSha256 = hash(text);
      return {
        sourceFile: {path, language: 'python', sourceSha256}, parseStatus: 'PARSED', coverage: {truncated: false},
        parserEvidence: {revisionSha256: hash('baseline'), sourcePath: path, sourceSha256},
        dependencies: path === 'consumer.py' ? [{kind: 'PYTHON_IMPORT', dependencyId: 'provider-edge', fromPath: path, requested: 'provider'}] : [],
      };
    })},
  };
  const renamed = 'def renamed():\n    return 1\n';
  const after = {
    ...structuredClone(before),
    revisionSha256: hash('renamed'),
    inventory: [
      {path: 'consumer.py', sourceSha256: hash('import provider\n')},
      {path: 'provider.py', sourceSha256: hash(renamed)},
    ],
  };
  after.python.files = structuredClone(before.python.files);
  after.python.files[1].sourceFile.sourceSha256 = hash(renamed);
  after.python.files[1].parserEvidence.sourceSha256 = hash(renamed);
  after.python.files.forEach(file => { file.parserEvidence.revisionSha256 = after.revisionSha256; });
  const impact = compareSubmittedDependencyImpact(before, after);
  const freshness = assessPythonReviewFreshness({review: result, impact});
  assert.equal(impact.cacheReuseAuthorized, false);
  assert.equal(freshness.status, 'PROVIDER_OBSERVATION_STALE');
  assert.ok(freshness.stale.includes('consumer.py'));
  assert.equal(freshness.executed, false);
  assert.equal(freshness.runtimeResolution, 'NOT_EVALUATED');
  assert.equal(freshness.cacheReuseAuthorized, false);
});

