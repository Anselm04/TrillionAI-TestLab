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
