import assert from 'node:assert/strict';
import {test} from 'node:test';
import {matchSubmittedPythonMemberDeclarations, traceSubmittedPythonDependencies, resolveSubmittedPythonImports} from '../src/python-submitted-imports.js';

const revisionSha256 = 'a'.repeat(64);
const sourceSha256 = 'b'.repeat(64);
function parsed(path, requested = [], options = {}) {
  return {
    sourceFile: {path, language: 'python', sourceSha256},
    parseStatus: 'PARSED',
    coverage: {truncated: false},
    parserEvidence: {revisionSha256, sourcePath: path, sourceSha256},
    dependencies: requested.map((name, index) => ({
      kind: 'PYTHON_IMPORT', dependencyId: String(index), fromPath: path, requested: name
    })),
    ...options
  };
}

test('matches absolute and relative Python modules under the declared submitted root', () => {
  const files = [
    parsed('src/app/__init__.py'),
    parsed('src/app/sub/__init__.py', ['.']),
    parsed('src/app/sub/current.py', ['app.util', '..util', '.other', '...', 'sys']),
    parsed('src/app/sub/other.py'),
    parsed('src/app/util.py')
  ];
  const result = resolveSubmittedPythonImports({files, revisionSha256, sourceRoot: 'src'});
  assert.equal(result.executed, false);
  assert.equal(result.runtimeResolution, 'NOT_EVALUATED');
  assert.equal(result.importedMembers, 'NOT_EVALUATED');
  assert.equal(result.files[1].imports[0].toPath, 'src/app/sub/__init__.py');
  assert.deepEqual(result.files[2].imports.map(edge => edge.toPath), [
    'src/app/util.py', 'src/app/util.py', 'src/app/sub/other.py', null, null
  ]);
  assert.deepEqual(result.files[2].imports.slice(3).map(edge => edge.unresolvedReason), [
    'RELATIVE_IMPORT_OUTSIDE_PACKAGE', 'NO_SUBMITTED_REGULAR_MODULE'
  ]);
});

test('refuses ambiguous modules, namespace layouts and incomplete parser results', () => {
  const files = [
    parsed('main.py', ['ambiguous', 'namespace.leaf', 'missing', 'file.leaf']),
    parsed('ambiguous.py'), parsed('ambiguous/__init__.py'),
    parsed('namespace/leaf.py'), parsed('missing.py', ['ambiguous'], {parseStatus: 'PARTIAL'}),
    parsed('file.py'), parsed('file/leaf.py')
  ];
  const result = resolveSubmittedPythonImports({files, revisionSha256});
  assert.deepEqual(result.files[0].imports.map(edge => edge.unresolvedReason), [
    'AMBIGUOUS_SUBMITTED_MODULE', 'NO_SUBMITTED_REGULAR_MODULE',
    'INCOMPLETE_PARSER_EVIDENCE', 'PARENT_IS_NOT_A_REGULAR_PACKAGE'
  ]);
  assert.equal(result.files[4].imports[0].toPath, null);
  assert.throws(() => resolveSubmittedPythonImports({files, revisionSha256: 'c'.repeat(64)}), /match the revision/);
  assert.throws(() => resolveSubmittedPythonImports({files: [files[0], files[0]], revisionSha256}), /Invalid submitted/);
});

test('traces module and package initializer dependencies through a cycle', () => {
  const files = [
    parsed('src/main.py', ['app.worker', 'external']),
    parsed('src/app/__init__.py', ['.config']),
    parsed('src/app/config.py'),
    parsed('src/app/worker.py', ['main', 'app.more']),
    parsed('src/app/more.py', [], {parseStatus: 'PARTIAL'}),
    parsed('src/unrelated.py', ['outside'])
  ];
  const input = {files, revisionSha256, sourceRoot: 'src', entryPath: 'src/main.py'};
  const trace = traceSubmittedPythonDependencies(input);
  assert.equal(trace.status, 'UNRESOLVED_IMPORTS_REMAIN');
  assert.equal(trace.executed, false);
  assert.deepEqual(trace.files.map(file => file.path), [
    'src/app/__init__.py', 'src/app/config.py', 'src/app/worker.py', 'src/main.py'
  ]);
  assert.ok(trace.files.every(file => file.sourceSha256 === sourceSha256));
  assert.deepEqual(trace.unresolvedImports.map(edge => [edge.fromPath, edge.requested, edge.unresolvedReason]), [
    ['src/app/worker.py', 'app.more', 'INCOMPLETE_PARSER_EVIDENCE'],
    ['src/main.py', 'external', 'NO_SUBMITTED_REGULAR_MODULE']
  ]);
  assert.deepEqual(traceSubmittedPythonDependencies({...input, files: [...files].reverse()}), trace);
  assert.equal(traceSubmittedPythonDependencies({...input, entryPath: 'src/app/more.py'}).status,
    'INCOMPLETE_ENTRY_PARSER_EVIDENCE');
  assert.throws(() => traceSubmittedPythonDependencies({...input, entryPath: 'other.py'}), /entry path/);
});

test('matches explicit from-import members to direct submitted declarations while retaining uncertainty', () => {
  const requester = parsed('pkg/current.py', ['.helper', '.missing', '.helper']);
  requester.dependencies[0].importedMembers = [
    {name: 'use', alias: 'alias'}, {name: 'ambiguous', alias: null}, {name: 'missing', alias: null}
  ];
  requester.dependencies[1].importedMembers = [{name: 'use', alias: null}];
  requester.dependencies[2].importedMembers = [{name: '*', alias: null}];
  const target = parsed('pkg/helper.py');
  target.symbols = [
    {symbolId: 'target-use', name: 'use', kind: 'function', startByte: 0, endByte: 12},
    {symbolId: 'target-first', name: 'ambiguous', kind: 'function', startByte: 13, endByte: 25},
    {symbolId: 'target-second', name: 'ambiguous', kind: 'class', startByte: 26, endByte: 38},
    {symbolId: 'nested', name: 'missing', kind: 'function', startByte: 39, endByte: 47},
  ].map(symbol => ({...symbol, path: target.sourceFile.path, sourceSha256, scopeId: null}));
  target.parserEvidence.topLevelNodes = target.symbols.slice(0, 3).map(({kind, startByte, endByte}) =>
    ({kind: kind === 'class' ? 'ClassDef' : 'FunctionDef', startByte, endByte}));
  const report = matchSubmittedPythonMemberDeclarations({files: [parsed('pkg/__init__.py'), requester, target], revisionSha256});
  assert.deepEqual(report.members.map(member => [member.name, member.localName, member.status, member.symbolId]), [
    ['use', 'alias', 'DECLARATION_CANDIDATE', 'target-use'],
    ['ambiguous', 'ambiguous', 'AMBIGUOUS_DECLARATION', null],
    ['missing', 'missing', 'NO_DIRECT_DECLARATION', null],
    ['use', 'use', 'MODULE_UNRESOLVED', null],
    ['*', null, 'STAR_IMPORT_UNRESOLVED', null]
  ]);
  assert.equal(report.runtimeResolution, 'NOT_EVALUATED');
  assert.equal(report.executed, false);
  requester.dependencies[0].importedMembers = [{name: 'use', alias: 'not a name'}];
  assert.throws(() => matchSubmittedPythonMemberDeclarations({files: [requester, target], revisionSha256}), /member/);
});
