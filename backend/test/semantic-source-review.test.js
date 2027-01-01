import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {chmod, mkdtemp, rename, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import discovery from './fixtures/python-discovery.json' with {type: 'json'};
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {createSemanticEvidenceBundle, verifySemanticEvidenceBundle} from '../src/semantic-evidence.js';
import {reviewSemanticSources} from '../src/semantic-source-review.js';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const scope = {tenantId: 'tenant-a', runId: 'run-1', revisionSha256: hash('revision'), policySha256: hash('policy')};
const source = 'const café = 1;\r\nfunction total(π) {\r  return café + π;\n}\n';
const toolchain = {analyzerId: 'fixture', analyzerVersion: '1', analyzerSha256: hash('analyzer'),
  runtimeSha256: hash('runtime'), grammarId: 'grammar', grammarVersion: '1', grammarSha256: hash('grammar')};

async function fixture(t, texts = [source, 'total(2);\n']) {
  const root = await mkdtemp(join(tmpdir(), 'semantic-source-review-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const store = new HcieSourceStore(join(root, 'objects'));
  const input = {...scope, inventoryEntries: [], sourceFiles: [], symbols: [], references: [], dependencies: []};
  const paths = [], bytes = texts.map(text => Buffer.from(text));
  for (const [i, data] of bytes.entries()) {
    const actual = join(root, 'captured-' + i);
    await writeFile(actual, data);
    const captured = await store.capture(actual);
    await rm(actual);
    const path = 'src/π file-' + i;
    paths.push(join(await store.root(), captured.sha256));
    input.inventoryEntries.push({path, ...captured, status: 'INDEXED', reason: null});
    input.sourceFiles.push({path, sourceSha256: captured.sha256, bytes: captured.bytes, language: 'typescript',
      languageVersion: 'UNKNOWN', frameworks: [], parseStatus: 'PARSED', toolchain: {...toolchain}});
  }
  const span = (i, token, startLine, endLine = startLine, after = 0) => {
    const startByte = bytes[i].indexOf(token, after);
    assert.notEqual(startByte, -1);
    const {path, sourceSha256} = input.sourceFiles[i];
    return {path, sourceSha256, startByte, endByte: startByte + Buffer.byteLength(token), startLine, endLine};
  };
  function request(records = input) {
    const inventory = [...records.inventoryEntries].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
    const inventoryDigest = hash(records.revisionSha256 + '\n' + inventory.map(entry => JSON.stringify(entry) + '\n').join(''));
    const bundle = createSemanticEvidenceBundle({...records, inventoryDigest});
    assert.equal(verifySemanticEvidenceBundle(bundle), true);
    return {bundle, expected: {...scope, revisionSha256: records.revisionSha256, inventoryDigest, bundleSha256: bundle.bundleSha256}, store};
  }
  if (texts[0] === source) {
    input.symbols.push(
      {symbolId: 'c', kind: 'variable', name: 'café', exported: true, ...span(0, 'café', 1)},
      {symbolId: 'f', kind: 'function', name: 'total', exported: true,
        ...span(0, 'function total(π) {\r  return café + π;\n}', 2, 4)},
      {symbolId: 'p', kind: 'parameter', scopeId: 'f', name: 'π', exported: false, ...span(0, 'π', 2)});
    input.references.push(
      {referenceId: 'r1', kind: 'READ', name: 'café', ...span(0, 'café', 3, 3, 15),
        resolution: 'RESOLVED', targetSymbolIds: ['c']},
      {referenceId: 'r2', kind: 'READ', name: 'π', ...span(0, 'π', 3, 3, 40),
        resolution: 'UNRESOLVED', targetSymbolIds: [], unresolvedReason: 'Binding unverified'},
      {referenceId: 'r3', kind: 'CALL', name: 'total', ...span(1, 'total', 1),
        resolution: 'AMBIGUOUS', targetSymbolIds: ['c', 'f']});
  }
  return {input, store, span, paths, request, root};
}

test('review binds all indexed files to digests, exact physical spans and separate coverage', async t => {
  const {request} = await fixture(t);
  const options = request();
  const review = await reviewSemanticSources(options);
  assert.equal(review.status, 'SOURCE_RANGES_VERIFIED');
  assert.equal(review.verifiedFiles, 2);
  assert.equal(review.verifiedBytes, Buffer.byteLength(source + 'total(2);\n'));
  assert.equal(review.verifiedSymbols, 3);
  assert.equal(review.verifiedReferences, 3);
  assert.equal(review.coverage.unresolvedReferences, 1);
  assert.equal(review.coverage.ambiguousReferences, 1);
  for (const [key, value] of Object.entries(options.expected)) assert.equal(review[key], value);
  assert.ok(Object.isFrozen(review) && Object.isFrozen(review.coverage));
  assert.equal(review.parsingVerified, false);
  assert.equal(review.resolutionVerified, false);
  assert.equal(review.semanticCompletenessVerified, false);
  assert.equal(review.productionReady, false);
  assert.equal(review.deploymentAuthorized, false);
  assert.deepEqual(await reviewSemanticSources(options), review);
  assert.doesNotMatch(JSON.stringify(review), /café|file-0|file-1/);
});

test('every external identity pin is mandatory before reading any source', async t => {
  const {request} = await fixture(t);
  const options = request();
  let reads = 0;
  for (const key of Object.keys(options.expected)) {
    for (const replacement of [undefined, 'other']) {
      await assert.rejects(reviewSemanticSources({...options, expected: {...options.expected, [key]: replacement},
        checkCapacity: () => { reads++; return true; }}), /SCOPE_MISMATCH/);
    }
  }
  assert.equal(reads, 0);
  const changed = structuredClone(options.bundle);
  changed.references[0].startLine++;
  await assert.rejects(reviewSemanticSources({...options, bundle: changed}), /INVALID_SEMANTIC_BUNDLE/);
  await assert.rejects(reviewSemanticSources({...options, store: {root: async () => '/tmp'}}), /INVALID_SEMANTIC_REVIEW/);
});

test('freshly sealed but false lines, UTF-8 boundaries and name claims are rejected', async t => {
  const {input, request} = await fixture(t);
  for (const [mutate, reason] of [
    [r => { r.symbols[1].endLine = 3; }, /PHYSICAL_LINE/],
    [r => { r.references[0].startLine = 2; }, /PHYSICAL_LINE/],
    [r => { r.symbols[0].endByte--; }, /RANGE_BOUNDARY/],
    [r => { r.references[1].startByte++; }, /RANGE_BOUNDARY/],
    [r => { r.symbols[1].startByte--; }, /RANGE_BOUNDARY/],
    [r => { r.references[2].endByte--; }, /NAME_MISMATCH/],
    [r => { r.symbols[1].name = 'substitute'; }, /NAME_MISMATCH/],
    [r => { r.references[1].name = 'a'; }, /NAME_MISMATCH/],
  ]) {
    const changed = structuredClone(input);
    mutate(changed);
    await assert.rejects(reviewSemanticSources(request(changed)), reason);
  }
});

test('scope cycles, non-enclosing declarations and conflicting reference evidence fail closed', async t => {
  const {input, request, span} = await fixture(t);
  for (const [mutate, reason] of [
    [r => { r.symbols[1].scopeId = 'f'; }, /SCOPE_CYCLE/],
    [r => { r.symbols[1].scopeId = 'p'; }, /SCOPE_CYCLE/],
    [r => { r.symbols[0].scopeId = 'f'; }, /NOT_ENCLOSING/],
    [r => { Object.assign(r.symbols[2], span(1, 'total', 1)); }, /NOT_ENCLOSING/],
    [r => { r.references.push({...r.references[0], referenceId: 'second', targetSymbolIds: ['p']}); },
      /CONFLICTING_SEMANTIC_REFERENCE/],
  ]) {
    const changed = structuredClone(input);
    mutate(changed);
    await assert.rejects(reviewSemanticSources(request(changed)), reason);
  }
});

test('partial, failed, unsupported and excluded inputs remain disclosed and cannot support definitive findings', async t => {
  const {request, input} = await fixture(t, ['ok', 'partial', 'broken', Buffer.from([0xff])]);
  const [, partial, failed, unsupported] = input.sourceFiles;
  partial.parseStatus = 'PARTIAL';
  failed.parseStatus = 'FAILED';
  unsupported.parseStatus = 'UNSUPPORTED';
  unsupported.toolchain = null;
  input.inventoryEntries.push({path: 'unreadable', sha256: null, bytes: null, status: 'UNREADABLE', reason: 'missing'},
    {path: 'excluded', sha256: null, bytes: 90000, status: 'EXCLUDED', reason: 'limit'});
  const result = await reviewSemanticSources(request());
  assert.equal(result.status, 'INCOMPLETE');
  assert.equal(result.verifiedFiles, 4);
  assert.equal(result.coverage.inventoriedFiles, 6);
  for (const key of ['partialFiles', 'failedFiles', 'unsupportedFiles', 'unreadableFiles', 'excludedFiles']) {
    assert.equal(result.coverage[key], 1);
  }
  for (const file of [partial, failed, unsupported]) {
    const edge = {fromPath: input.sourceFiles[0].path, toPath: file.path, kind: 'import', status: 'RESOLVED_INTERNAL'};
    await assert.rejects(reviewSemanticSources(request({...input, dependencies: [edge]})), /UNSUPPORTED_SEMANTIC_FINDING/);
  }
  const {request: withSymbols, input: partialSymbols} = await fixture(t);
  partialSymbols.sourceFiles[1].parseStatus = 'PARTIAL';
  await assert.rejects(reviewSemanticSources(withSymbols()), /UNSUPPORTED_SEMANTIC_FINDING/);
  partialSymbols.sourceFiles[0].parseStatus = 'PARTIAL';
  await assert.rejects(reviewSemanticSources(withSymbols()), /UNSUPPORTED_SEMANTIC_FINDING/);
  unsupported.parseStatus = 'PARSED';
  unsupported.toolchain = toolchain;
  await assert.rejects(reviewSemanticSources(request()), /SOURCE_NOT_UTF8/);
});

test('the Python worker representation binds full declarations and NAME_READ identifiers', async t => {
  const text = 'def add(a: int) -> int:\n    return a\n';
  const {input, span, request} = await fixture(t, [text]);
  const file = input.sourceFiles[0];
  file.language = 'python';
  file.toolchain.analyzerId = 'testlab-python-ast';
  const identifier = ({path, kind, name, startByte, endByte}) => hash(JSON.stringify([path, kind, name, startByte, endByte]));
  const fn = {name: 'add', kind: 'function', exported: true, ...span(0, text.trim(), 1, 2)};
  fn.symbolId = identifier(fn);
  const arg = {name: 'a', kind: 'parameter', scopeId: fn.symbolId, exported: false, ...span(0, 'a: int', 1)};
  arg.symbolId = identifier(arg);
  const read = {kind: 'NAME_READ', name: 'a', resolution: 'UNRESOLVED', targetSymbolIds: [],
    unresolvedReason: 'not qualified', ...span(0, 'a', 2, 2, 29)};
  read.referenceId = identifier(read);
  input.symbols.push(fn, arg);
  input.references.push(read);
  const report = await reviewSemanticSources(request());
  assert.equal(report.verifiedSymbols, 2);
  assert.equal(report.verifiedReferences, 1);
  arg.scopeId = null;
  await assert.rejects(reviewSemanticSources(request()), /PYTHON_SCOPE_MISMATCH/);
  arg.scopeId = fn.symbolId;
  read.referenceId = 'forged';
  await assert.rejects(reviewSemanticSources(request()), /RECORD_ID_MISMATCH/);
  read.referenceId = identifier(read);
  fn.name = 'wrong';
  fn.symbolId = identifier(fn);
  arg.scopeId = fn.symbolId;
  await assert.rejects(reviewSemanticSources(request()), /NAME_MISMATCH/);
});

test('missing, replaced, writable or symlinked objects cannot be substituted with a logical path', async t => {
  const {paths, request, root, input} = await fixture(t);
  const options = request();
  const object = paths[0], saved = join(root, 'original');
  await chmod(object, 0o600);
  await assert.rejects(reviewSemanticSources(options), /NOT_IMMUTABLE/);
  await chmod(object, 0o400);
  await rename(object, saved);
  await assert.rejects(reviewSemanticSources(options), /SOURCE_UNAVAILABLE/);
  await symlink(saved, object);
  await assert.rejects(reviewSemanticSources(options), /SOURCE_UNAVAILABLE/);
  await rm(object);
  await writeFile(object, Buffer.alloc(input.sourceFiles[0].bytes, 65), {mode: 0o400});
  await assert.rejects(reviewSemanticSources(options), /DIGEST_MISMATCH/);
  await rm(object);
  await writeFile(object, 'truncated', {mode: 0o400});
  await assert.rejects(reviewSemanticSources(options), /NOT_IMMUTABLE/);
});

test('changing a digest path after open or during a later file invalidates the review', async t => {
  for (const replaceDuring of [3, 6]) {
    const {paths, request, root} = await fixture(t);
    let checks = 0;
    await assert.rejects(reviewSemanticSources({...request(), checkCapacity: async () => {
      if (++checks === replaceDuring) {
        const replacement = join(root, 'replacement');
        await writeFile(replacement, source, {mode: 0o400});
        await rename(replacement, paths[0]);
      }
      return true;
    }}), /SOURCE_CHANGED/);
    assert.ok(checks >= replaceDuring);
  }
});

test('review budgets fail before source reads and a delayed capacity check is cancellable', async t => {
  const {request} = await fixture(t);
  const options = request();
  let checks = 0;
  for (const limit of [{maxTotalBytes: 8}, {maxFileBytes: 3}, {maxRecords: 1}, {maxFiles: 1}, {maxFileBytes: Infinity}]) {
    await assert.rejects(reviewSemanticSources({...options, ...limit, checkCapacity: () => { checks++; return true; }}),
      /LIMIT|INVALID_SEMANTIC_REVIEW/);
  }
  assert.equal(checks, 0);
  await assert.rejects(reviewSemanticSources({...options, signal: AbortSignal.abort()}), /CANCELLED/);
  await assert.rejects(reviewSemanticSources({...options, checkCapacity: () => 'true'}), /REVIEW_PAUSED/);
  const controller = new AbortController(), reached = Promise.withResolvers();
  const pending = reviewSemanticSources({...options, signal: controller.signal, checkCapacity: () => {
    if (++checks === 3) { reached.resolve(); return new Promise(() => {}); }
    return true;
  }});
  await reached.promise;
  controller.abort();
  await assert.rejects(pending, /CANCELLED/);
});

test('a private snapshot prevents evidence mutation across asynchronous reads', async t => {
  const {request} = await fixture(t);
  const {bundle, expected, store} = request();
  const untrusted = structuredClone(bundle);
  const result = await reviewSemanticSources({bundle: untrusted, expected, store, checkCapacity() {
    untrusted.symbols[0].name = 'wrong';
    untrusted.references.length = 0;
    untrusted.sourceFiles[0].path = '/tmp/untrusted';
    return true;
  }});
  assert.equal(result.verifiedReferences, bundle.references.length);
  assert.equal(result.bundleSha256, bundle.bundleSha256);
});

test('physical line changes and UTF-8 characters crossing 64 KiB reads remain exact', async t => {
  for (const prefix of [' '.repeat(65535) + '\r\n', '\r' + ' '.repeat(65534)]) {
    const {request, input, span} = await fixture(t, [prefix + '猫\n']);
    input.references.push({...span(0, '猫', 2), name: '猫', referenceId: 'cat', kind: 'READ',
      resolution: 'UNRESOLVED', unresolvedReason: 'Not assessed', targetSymbolIds: []});
    assert.equal((await reviewSemanticSources(request())).verifiedReferences, 1);
    input.references[0].startByte++;
    await assert.rejects(reviewSemanticSources(request()), /RANGE_BOUNDARY/);
  }
});

test('a substring of a longer identifier cannot establish an exact source name', async t => {
  const {request, input, span} = await fixture(t, ['address']);
  input.references.push({...span(0, 'add', 1), name: 'add', referenceId: 'read', kind: 'READ',
    resolution: 'UNRESOLVED', unresolvedReason: 'Not assessed', targetSymbolIds: []});
  await assert.rejects(reviewSemanticSources(request()), /NAME_MISMATCH/);
});

test('stored Python discovery fixtures reproduce declaration scopes and source identities', async t => {
  // These persisted records are reproduced by python_ast_worker_test.py.
  // Toolchain metadata here is synthetic. No guest or parser is launched.
  const {input, request} = await fixture(t, discovery.map(row => row.text));
  input.revisionSha256 = discovery[0].report.revisionSha256;
  for (const [index, {report}] of discovery.entries()) {
    const file = input.sourceFiles[index];
    assert.equal(file.sourceSha256, report.sourceSha256);
    assert.equal(file.bytes, report.sourceBytes);
    assert.equal(input.revisionSha256, report.revisionSha256);
    input.inventoryEntries[index].path = report.sourcePath;
    Object.assign(file, {path: report.sourcePath, language: report.language, languageVersion: report.languageVersion,
      parseStatus: report.parseStatus, toolchain: {...toolchain, analyzerId: 'testlab-python-ast'}});
    input.symbols.push(...report.symbols);
    input.references.push(...report.references);
    input.dependencies.push(...report.dependencies);
  }
  const result = await reviewSemanticSources(request());
  assert.equal(result.status, 'SOURCE_RANGES_VERIFIED');
  assert.equal(result.verifiedFiles, 10);
  assert.equal(result.verifiedSymbols, 22);
  assert.equal(result.verifiedReferences, 4);
  assert.equal(result.coverage.unresolvedReferences, 4);
  assert.equal(result.semanticCompletenessVerified, false);
  assert.equal(Object.hasOwn(result, 'verifiedPythonImports'), false);
  const v3 = await reviewSemanticSources(request({...input, schemaVersion: 3}));
  assert.equal(v3.status, 'SOURCE_RANGES_VERIFIED');
  assert.equal(v3.verifiedPythonImports, 11);
  assert.equal(v3.coverage.unresolvedDependencies, 11);
});

function importId({fromPath, kind, requested, startByte, endByte}) {
  return hash(JSON.stringify([fromPath, kind, requested, startByte, endByte]));
}

async function pythonImports(t) {
  const first = 'import helpers as default_helpers, sys.path';
  const second = 'from helpers import choose as hint';
  const third = 'from helpers import (\r\n  café as c, # keep order\r\n  π,\n)';
  const fourth = 'from .. import *';
  const text = first + '; ' + second + '\r' + third + '\n' + fourth + '\n';
  const {input, span, request} = await fixture(t, [text]);
  input.schemaVersion = 3;
  input.completedCapabilities = ['AST', 'IMPORTS'];
  const file = input.sourceFiles[0];
  file.language = 'python';
  file.languageVersion = '3.12.8';
  file.toolchain.analyzerId = 'testlab-python-ast';
  const add = (statement, requested, startLine, endLine, importedMembers) => {
    const {path, startByte, endByte} = span(0, statement, startLine, endLine);
    const edge = {fromPath: path, toPath: null, kind: 'PYTHON_IMPORT', status: 'UNRESOLVED',
      requested, unresolvedReason: 'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED',
      startByte, endByte, startLine, endLine, ...(importedMembers ? {importedMembers} : {})};
    input.dependencies.push({...edge, dependencyId: importId(edge)});
  };
  add(first, 'helpers', 1, 1);
  add(first, 'sys.path', 1, 1);
  add(second, 'helpers', 1, 1, [{name: 'choose', alias: 'hint'}]);
  add(third, 'helpers', 2, 5, [{name: 'café', alias: 'c'}, {name: 'π', alias: null}]);
  add(fourth, '..', 6, 6, [{name: '*', alias: null}]);
  return {input, request};
}

test('schema 3 preserves distinct declarations, alias order and physical occurrences of a requested module', async t => {
  const {input, request} = await pythonImports(t);
  const {bundle} = request();
  const edges = bundle.dependencies;
  assert.equal(edges.filter(edge => edge.requested === 'helpers').length, 3);
  assert.equal(bundle.coverage.unresolvedDependencies, 5);
  for (const row of input.dependencies) {
    const sealed = edges.find(edge => edge.dependencyId === row.dependencyId);
    assert.deepEqual(sealed, {...row, sourceSha256: input.sourceFiles[0].sourceSha256, externalRef: null});
    if (row.importedMembers) assert.ok(Object.isFrozen(sealed.importedMembers[0]));
  }
  assert.equal(request({...input, dependencies: [...input.dependencies].reverse()}).bundle.bundleSha256, bundle.bundleSha256);
  assert.ok(verifySemanticEvidenceBundle(JSON.parse(JSON.stringify(bundle))));
  const review = await reviewSemanticSources(request());
  assert.equal(review.verifiedPythonImports, 5);
  assert.equal(review.resolutionVerified, false);
  assert.equal(review.status, 'SOURCE_RANGES_VERIFIED');
  const corrupted = structuredClone(bundle);
  corrupted.dependencies.find(edge => edge.importedMembers).importedMembers[0].name = 'changed';
  assert.equal(verifySemanticEvidenceBundle(corrupted), false);
  const prior = {...input, schemaVersion: 2, dependencies: [input.dependencies[2]]};
  const legacy = await reviewSemanticSources(request(prior));
  assert.equal(Object.hasOwn(legacy, 'verifiedPythonImports'), false);
  assert.equal(Object.hasOwn(request(prior).bundle.dependencies[0], 'dependencyId'), false);
  assert.throws(() => request({...input, schemaVersion: 2}), /Duplicate/);
  for (const mutate of [
    edge => { edge.importedMembers[0].name = 'another'; },
    edge => { edge.importedMembers[0].alias = 'replacement'; },
    edge => { edge.importedMembers.reverse(); },
    edge => { edge.importedMembers.pop(); },
    edge => { delete edge.importedMembers; },
    edge => { edge.requested = 'elsewhere'; },
  ]) {
    const changed = structuredClone(input);
    const edge = changed.dependencies[3];
    mutate(edge);
    edge.dependencyId = importId(edge);
    const options = request(changed);
    assert.notEqual(options.bundle.bundleSha256, bundle.bundleSha256);
    await assert.rejects(reviewSemanticSources(options), /PYTHON_IMPORT_MISMATCH/);
  }
});

test('schema 3 rejects malformed, contradictory and unbound Python import records', async t => {
  const {input, request} = await pythonImports(t);
  for (const mutate of [
    row => { row.dependencyId = hash('other'); },
    row => { row.sourceSha256 = hash('changed'); },
    row => { delete row.startLine; },
    row => { row.endByte = Number.MAX_SAFE_INTEGER; },
    row => { row.requested = 'other'; },
    row => { row.requested = 'bad.module..name'; row.dependencyId = importId(row); },
    row => { row.kind = 'GENERIC_IMPORT'; },
    row => { row.status = 'RESOLVED_EXTERNAL'; row.externalRef = 'helpers'; delete row.requested; delete row.unresolvedReason; },
    row => { row.importedMembers = []; },
    row => { row.importedMembers = new Array(4097).fill({name: 'x', alias: null}); },
    row => { row.importedMembers = new Array(2); },
    row => { row.importedMembers[0].alias = 'a.b'; },
    row => { row.importedMembers[0].name = '*'; },
    row => { delete row.importedMembers[0].alias; },
    row => { row.importedMembers[0].unexpected = true; },
    row => { row.importedMembers[0].name = 'a-b'; },
    row => { row.importedMembers[0].alias = 'alias\u0000'; },
  ]) {
    const changed = structuredClone(input);
    mutate(changed.dependencies[2]);
    assert.throws(() => request(changed), TypeError);
  }
  const duplicate = structuredClone(input.dependencies[2]);
  duplicate.importedMembers[0].alias = 'conflicting';
  assert.throws(() => request({...input, dependencies: [...input.dependencies, duplicate]}), /Duplicate/);
  input.sourceFiles[0].language = 'javascript';
  assert.throws(() => request(), /Python import/);
});

test('schema 3 verifies exact byte boundaries, physical lines and per-statement module sets after resealing', async t => {
  const {input, request} = await pythonImports(t);
  for (const [index, mutate, expected] of [
    [2, row => { row.startByte++; }, /PYTHON_IMPORT_MISMATCH/],
    [2, row => { row.endByte--; }, /PYTHON_IMPORT_MISMATCH/],
    [2, row => { row.endByte++; }, /PYTHON_IMPORT_MISMATCH/],
    [3, row => { row.endLine--; }, /PHYSICAL_LINE_MISMATCH/],
    [3, row => { row.endByte = row.startByte + Buffer.byteLength('from helpers import (\r\n  café') - 1; }, /RANGE_BOUNDARY/],
    [1, row => { row.requested = 'sys'; }, /PYTHON_IMPORT_MISMATCH/],
    [1, row => { row.endByte--; }, /PYTHON_IMPORT_MISMATCH/],
  ]) {
    const changed = structuredClone(input);
    const edge = changed.dependencies[index];
    mutate(edge);
    edge.dependencyId = importId(edge);
    await assert.rejects(reviewSemanticSources(request(changed)), expected);
  }
  input.dependencies.shift();
  await assert.rejects(reviewSemanticSources(request()), /PYTHON_IMPORT_MISMATCH/);
});
