import assert from 'node:assert/strict';
import {test} from 'node:test';
import {resolveSubmittedPythonImports} from '../src/python-submitted-imports.js';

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
