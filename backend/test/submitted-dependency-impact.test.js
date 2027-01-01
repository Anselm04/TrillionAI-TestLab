import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {analyzeSubmittedDependencies, compareSubmittedDependencyImpact} from '../src/submitted-dependency-impact.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const inventory = (path, text) => ({path, sourceSha256: hash(text)});

function snapshot(corrected = false) {
  const revisionSha256 = hash(corrected ? 'candidate' : 'baseline');
  const scripts = {files: [
    {path: 'script/main.mjs', source: "import {value} from './middle.mjs'; export {value};"},
    {path: 'script/middle.mts', source: corrected ? 'export const value = 2;' : "export {value} from './leaf.mjs';"},
    ...(!corrected ? [{path: 'script/leaf.mts', source: 'export const value = 1;'}] : []),
  ]};
  const pythonFiles = [
    ['python/main.py', 'import pkg.nested.helper', ['pkg.nested.helper']],
    ['python/pkg/__init__.py', corrected ? 'option = 2' : 'option = 1', []],
    ['python/pkg/nested/__init__.py', '', []],
    ['python/pkg/nested/helper.py', '', []],
  ];
  const python = {
    sourceRoot: 'python',
    files: pythonFiles.map(([path, text, imports]) => {
      const {sourceSha256} = inventory(path, text);
      return {
        sourceFile: {path, language: 'python', sourceSha256}, parseStatus: 'PARSED', coverage: {truncated: false},
        parserEvidence: {revisionSha256, sourcePath: path, sourceSha256},
        dependencies: imports.map((requested, index) => ({
          kind: 'PYTHON_IMPORT', dependencyId: String(index), fromPath: path, requested,
        })),
      };
    }),
  };
  const goFiles = [
    ['go/main.go', 'package main\nimport "example.test/fixture/go/lib"', 'main', ['example.test/fixture/go/lib']],
    ['go/lib/index.go', 'package lib', 'lib', []],
    ['go/lib/helper.go', corrected ? 'package lib\nconst version = 2' : 'package lib\nconst version = 1', 'lib', []],
  ];
  const go = {
    modulePath: 'example.test/fixture',
    reports: goFiles.map(([sourcePath, text, packageName, imports]) => ({
      schemaVersion: 1, language: 'go', status: 'PARSED', executed: false, toolchain: 'go1.27.5',
      revisionSha256, sourcePath, sourceSha256: hash(text), packageName, imports,
    })),
  };
  return {
    revisionSha256, scripts, python, go,
    inventory: [
      ...scripts.files.map(file => inventory(file.path, file.source)),
      ...pythonFiles.map(([path, text]) => inventory(path, text)),
      ...goFiles.map(([path, text]) => inventory(path, text)),
    ],
  };
}

test('combines exact-revision script, Python package and Go package analysis dependencies', () => {
  const before = snapshot();
  const after = snapshot(true);
  const graph = analyzeSubmittedDependencies(before);
  assert.equal(graph.status, 'DECLARATIONS_RECORDED');
  assert.deepEqual(graph.rows.find(row => row.path === 'python/main.py').dependencies, [
    'python/pkg/__init__.py', 'python/pkg/nested/__init__.py', 'python/pkg/nested/helper.py',
  ]);
  assert.deepEqual(graph.rows.find(row => row.path === 'go/main.go').dependencies, ['go/lib/helper.go', 'go/lib/index.go']);
  assert.deepEqual(graph.graph.cycles, [['go/lib/helper.go', 'go/lib/index.go']]);
  const impact = compareSubmittedDependencyImpact(before, after);
  assert.equal(impact.status, 'DECLARED_IMPACT_RECORDED');
  assert.deepEqual(impact.changed, ['go/lib/helper.go', 'python/pkg/__init__.py', 'script/leaf.mts', 'script/middle.mts']);
  assert.deepEqual(impact.recheck, [
    'go/lib/helper.go', 'go/lib/index.go', 'go/main.go', 'python/main.py',
    'python/pkg/__init__.py', 'script/main.mjs', 'script/middle.mts',
  ]);
  assert.deepEqual(impact.removed, ['script/leaf.mts']);
  assert.equal(impact.cacheReuseAuthorized, false);
  assert.deepEqual(analyzeSubmittedDependencies({...before, inventory: [...before.inventory].reverse()}), graph);
});

test('unmodeled and stale inputs leave impact partial or fail the inventory binding', () => {
  const before = snapshot();
  const after = snapshot(true);
  after.inventory.push(inventory('unknown.rkt', '#lang racket'));
  after.go.reports[0].imports.push('net/http');
  const impact = compareSubmittedDependencyImpact(before, after);
  assert.equal(impact.status, 'PARTIAL');
  assert.deepEqual(impact.unresolved, ['go/main.go', 'unknown.rkt']);
  assert.equal(impact.cacheReuseAuthorized, false);

  after.go.reports[0].revisionSha256 = before.revisionSha256;
  assert.throws(() => analyzeSubmittedDependencies(after), /expected source and toolchain/);
  const switched = snapshot(true);
  switched.inventory.find(file => file.path === 'python/main.py').sourceSha256 = hash('different bytes');
  assert.throws(() => analyzeSubmittedDependencies(switched), /does not match inventory/);
  const modified = snapshot(true);
  modified.scripts.files[0].source = 'import("unknown");';
  assert.throws(() => analyzeSubmittedDependencies(modified), /does not match inventory/);
});

function schemaSnapshot(label, entries) {
  const files = entries.map(([path, body]) => {
    const source = 'syntax = "proto3"; ' + body;
    return {...inventory(path, source), source};
  });
  return {
    revisionSha256: hash(label), inventory: files.map(({path, sourceSha256}) => ({path, sourceSha256})),
    protobuf: {files},
  };
}

test('Proto3 impact follows public re-exports across edits and removed files without granting reuse', () => {
  const shared = ['shared.proto', 'message Request { string id = 1; }'];
  const facade = ['facade.proto', 'import public "shared.proto";'];
  const service = ['api.proto', 'import "facade.proto"; service API { rpc Get(Request) returns (Request); }'];
  const other = ['other.proto', 'message Other {}'];
  const before = schemaSnapshot('before', [service, facade, shared, other]);
  const after = schemaSnapshot('after', [other, facade, service, [shared[0], shared[1].replace('string', 'bytes')]]);
  const report = analyzeSubmittedDependencies(before);
  assert.equal(report.status, 'DECLARATIONS_RECORDED');
  assert.deepEqual(report.graph.edges, [
    {from: 'api.proto', to: 'facade.proto'}, {from: 'facade.proto', to: 'shared.proto'},
  ]);
  const impact = compareSubmittedDependencyImpact(before, after);
  assert.deepEqual(impact.changed, ['shared.proto']);
  assert.deepEqual(impact.recheck, ['api.proto', 'facade.proto', 'shared.proto']);
  assert.equal(impact.cacheReuseAuthorized, false);
  const missing = compareSubmittedDependencyImpact(before, schemaSnapshot('missing', [service, facade]));
  assert.deepEqual(missing.removed, ['other.proto', 'shared.proto']);
  assert.equal(missing.status, 'PARTIAL');
  assert.deepEqual(missing.unresolved, ['api.proto', 'facade.proto']);
  assert.deepEqual(missing.recheck, ['api.proto', 'facade.proto']);
});

test('Proto3 impact fails closed on mixed revisions, mismatched bytes, cycles and uncovered declarations', () => {
  const input = schemaSnapshot('valid', [['a.proto', 'message A {}']]);
  assert.throws(() => analyzeSubmittedDependencies({...input,
    protobuf: {...input.protobuf, revisionSha256: hash('different')}}), /revision/);
  assert.throws(() => analyzeSubmittedDependencies({...input,
    inventory: [inventory('a.proto', 'stale')]}), /inventory/);
  assert.throws(() => analyzeSubmittedDependencies({...input, protobuf: {files: [
    {...input.protobuf.files[0], source: 'message B {}'},
  ]}}), /digest/);
  for (const entries of [
    [['a.proto', 'import "b.proto";'], ['b.proto', 'import "a.proto";']],
    [['a.proto', 'extend Missing { string extra = 1; }']],
    [['a.proto', 'import weak "absent.proto";']],
    [['a.proto', 'message Invalid { string bad = ; }']],
  ]) {
    const partial = analyzeSubmittedDependencies(schemaSnapshot('invalid', entries));
    assert.equal(partial.status, 'PARTIAL');
    assert.ok(partial.rows.every(row => row.language === 'protobuf' && !row.complete));
  }
});
