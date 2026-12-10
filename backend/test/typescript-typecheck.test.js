import assert from 'node:assert/strict';
import {test} from 'node:test';
import {typeCheckTypeScriptFile} from '../src/typescript-syntax.js';

test('reports a type error without executing or emitting the source', () => {
  const source = 'export const value: number = "text";\nthrow new Error("executed");\n';
  const result = typeCheckTypeScriptFile(source, 'src/bad.ts');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.typeChecking, 'SINGLE_FILE_NO_LIB');
  assert.equal(result.coverage.moduleResolution, 'DISABLED');
  assert.equal(result.typeStatus, 'FAILED');
  assert.ok(result.diagnostics.some(item => /not assignable/i.test(item.message)));
});

test('does not resolve host modules or JSX', () => {
  const imported = typeCheckTypeScriptFile('import secret from "fs";\nexport const value: number = 1;\n', 'src/import.ts');
  assert.equal(imported.executed, false);
  assert.equal(imported.typeStatus, 'FAILED');
  assert.ok(imported.diagnostics.some(item => /cannot find name 'fs'/i.test(item.message)));
  assert.equal(imported.diagnostics.some(item => /root:/.test(item.message)), false);
  const jsx = typeCheckTypeScriptFile('export const view = <div />;', 'src/view.tsx');
  assert.equal(jsx.typeStatus, 'UNSUPPORTED');
  assert.equal(jsx.coverage.jsx, 'UNSUPPORTED');
});

test('accepts a single-file annotation that needs no library', () => {
  const result = typeCheckTypeScriptFile('export const value: number = 1;\n', 'src/ok.ts');
  assert.equal(result.typeStatus, 'CHECKED');
  assert.equal(result.executed, false);
  assert.deepEqual(result.diagnostics, []);
  assert.ok(result.coverage.omittedLibTypes > 0);
  assert.throws(() => typeCheckTypeScriptFile('export const value: number = 1;\n', '../escape.ts'));
});
