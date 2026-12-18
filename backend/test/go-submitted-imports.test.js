import test from 'node:test';
import assert from 'node:assert/strict';
import {resolveParsedGoImports, resolveSubmittedGoImports as resolve, summarizeParsedGoDependencies} from '../src/go-submitted-imports.js';

const revision = 'd'.repeat(64);
const file = (path, packageName, imports, packagePath) => ({
  path,
  packageName,
  packagePath: packagePath ?? `example.com/app/${path.slice(0, path.lastIndexOf('/'))}`,
  imports,
  status: 'PARSED',
  sourceSha256: 'a'.repeat(64),
  revisionSha256: revision,
});

test('an in-module import resolves and an external import is not followed', () => {
  const result = resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [
      file('cmd/server/main.go', 'main', ['fmt', 'example.com/app/internal/ledger']),
      file('internal/ledger/ledger.go', 'ledger', []),
    ],
  });
  assert.equal(result.status, 'RESOLVED_WITHIN_SUBMITTED_SET');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.moduleResolution, 'NOT_PERFORMED');
  assert.equal(result.counts.resolved, 1);
  assert.equal(result.counts.external, 1);
  assert.deepEqual(result.files[0].dependencies[1], {
    path: 'example.com/app/internal/ledger',
    category: 'resolved',
    files: ['internal/ledger/ledger.go'],
  });
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('a missing in-module import and a relative import stay unresolved', () => {
  const missing = resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [file('cmd/server/main.go', 'main', ['example.com/app/internal/missing'])],
  });
  assert.equal(missing.status, 'UNRESOLVED_REMAINS');
  assert.equal(missing.counts.unresolvedInModule, 1);
  assert.equal(missing.moduleResolution, 'NOT_PERFORMED');
  const relative = resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [file('cmd/server/main.go', 'main', ['./ledger'])],
  });
  assert.equal(relative.counts.unsupportedRelative, 1);
  assert.equal(relative.status, 'UNRESOLVED_REMAINS');
});

test('a package name conflict cannot be selected as a target', () => {
  const result = resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [
      file('internal/ledger/a.go', 'ledger', []),
      file('internal/ledger/b.go', 'money', []),
      file('cmd/server/main.go', 'main', ['example.com/app/internal/ledger']),
    ],
  });
  assert.deepEqual(result.packageNameConflicts, ['example.com/app/internal/ledger']);
  assert.equal(result.files.find(item => item.path === 'cmd/server/main.go').dependencies[0].category, 'unresolvedInModule');
  assert.equal(result.status, 'UNRESOLVED_REMAINS');
});

test('a root package path is derived from the module path', () => {
  const result = resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [{
      path: 'main.go',
      packageName: 'main',
      packagePath: 'example.com/app',
      imports: [],
      status: 'PARSED',
      sourceSha256: 'b'.repeat(64),
      revisionSha256: revision,
    }],
  });
  assert.equal(result.status, 'RESOLVED_WITHIN_SUBMITTED_SET');
  assert.equal(result.files[0].packagePath, 'example.com/app');
});

test('rejects a package path that does not match the file directory', () => {
  assert.throws(() => resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [file('internal/ledger/ledger.go', 'ledger', [], 'example.com/other')],
  }));
  assert.throws(() => resolve({
    modulePath: 'example.com/app',
    revisionSha256: revision,
    files: [file('internal/ledger/ledger.go', 'ledger', ['../secret'])],
  }));
  assert.throws(() => resolve({
    modulePath: 'example.com/app',
    revisionSha256: 'e',
    files: [file('internal/ledger/ledger.go', 'ledger', [])],
  }));
});

test('binds Go worker reports to the expected files before resolving imports', () => {
  const files = [
    {path: 'main.go', sourceSha256: 'a'.repeat(64)},
    {path: 'lib/lib.go', sourceSha256: 'b'.repeat(64)}
  ];
  const reports = files.map(({path, sourceSha256}, index) => ({
    sourcePath: path, sourceSha256, revisionSha256: revision, schemaVersion: 1,
    language: 'go', toolchain: 'go1.27.5', status: 'PARSED', executed: false,
    packageName: index === 0 ? 'main' : 'lib', imports: index === 0 ? ['example.com/app/lib'] : []
  }));
  const input = {modulePath: 'example.com/app', revisionSha256: revision, files, reports};
  assert.deepEqual(resolveParsedGoImports(input).files[0].dependencies[0].files, ['lib/lib.go']);
  for (const change of [{sourceSha256: 'c'.repeat(64)}, {toolchain: 'go1.27.4'}, {executed: true}, {status: 'TRUNCATED'}]) {
    assert.throws(() => resolveParsedGoImports({...input, reports: [{...reports[0], ...change}, reports[1]]}),
      /does not match/);
  }
  assert.throws(() => resolveParsedGoImports({...input, reports: [reports[0], reports[0]]}), /does not match/);
});


test('groups cycles from digest-bound Go parser reports and leaves external coverage open', () => {
  const modulePath = 'example.com/app';
  const fixture = [
    ['a/a.go', 'a', ['example.com/app/b', 'fmt']],
    ['a/other.go', 'a', ['example.com/app/b']],
    ['b/b.go', 'b', ['example.com/app/a']],
    ['c/c.go', 'c', ['example.com/app/c']],
  ];
  const files = fixture.map(([path], index) => ({path, sourceSha256: String(index).repeat(64)}));
  const reports = files.map(({path, sourceSha256}, index) => ({
    sourcePath: path, sourceSha256, revisionSha256: revision, schemaVersion: 1,
    language: 'go', toolchain: 'go1.27.5', status: 'PARSED', executed: false,
    packageName: fixture[index][1], imports: fixture[index][2],
  }));
  const result = summarizeParsedGoDependencies({modulePath, revisionSha256: revision, files, reports});
  assert.equal(result.executed, false);
  assert.equal(result.graph.status, 'CYCLE_OBSERVED');
  assert.equal(result.graph.completeWithinDeclaredScope, false);
  assert.deepEqual(result.graph.cycles, [['example.com/app/a', 'example.com/app/b'], ['example.com/app/c']]);
  assert.equal(result.graph.edges.length, 3);
});
