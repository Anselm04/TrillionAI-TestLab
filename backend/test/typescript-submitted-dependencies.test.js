import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {resolveSubmittedTypeScriptDependencies} from '../src/typescript-submitted-dependencies.js';

const library = [
  'export function read(value: number): number { return value; }',
  'export const label = "submitted";',
  'export interface Item { value: number }',
  '',
].join('\n');

test('resolves a relative import to an exported name in the submitted set', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport const value = read(1);\n'},
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.hostFilesystem, 'NOT_READ');
  assert.equal(result.coverage.reExports, 'NOT_FOLLOWED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  const imported = result.files[0].imports[0];
  assert.equal(imported.status, 'RESOLVED_SUBMITTED');
  assert.equal(imported.resolvedPath, 'src/lib.ts');
  assert.deepEqual(imported.names, [{local: 'read', exported: 'read', status: 'EXPORTED'}]);
});

test('keeps bare specifiers, missing files and re-exports unresolved', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {
      path: 'src/app.ts',
      source: [
        'import { readFile } from "node:fs";',
        'import { missing } from "./absent";',
        'import { forwarded } from "./barrel";',
        'export const value = readFile("a");',
        '',
      ].join('\n'),
    },
    {path: 'src/barrel.ts', source: 'export { read as forwarded } from "./lib";\n'},
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(result.executed, false);
  assert.equal(result.status, 'UNRESOLVED_REMAINS');
  const [nodeImport, absent, barrel] = result.files[0].imports;
  assert.equal(nodeImport.status, 'EXTERNAL_UNRESOLVED');
  assert.equal(nodeImport.resolvedPath, null);
  assert.equal(absent.status, 'UNRESOLVED');
  assert.equal(barrel.status, 'RESOLVED_SUBMITTED');
  assert.equal(barrel.resolvedPath, 'src/barrel.ts');
  assert.equal(barrel.names[0].status, 'RE_EXPORT_NOT_FOLLOWED');
  const barrelEdge = result.files[1].imports[0];
  assert.equal(barrelEdge.status, 'RE_EXPORT_NOT_FOLLOWED');
  assert.equal(barrelEdge.resolvedPath, 'src/lib.ts');
});

test('resolves a type import and rejects paths that escape the submitted set', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {path: 'src/app.ts', source: 'import type { Item } from "./lib";\nexport type Use = Item;\n'},
    {path: 'src/lib.ts', source: library},
    {path: 'src/escape.ts', source: 'import { read } from "../../src/lib";\n'},
  ]);
  assert.equal(result.files[0].imports[0].names[0].status, 'TYPE_EXPORTED');
  assert.equal(result.files[2].imports[0].status, 'UNRESOLVED');
  assert.equal(result.files[2].imports[0].resolvedPath, null);
  const tsx = resolveSubmittedTypeScriptDependencies([{path: 'src/view.tsx', source: 'export const value = 1;\n'}]);
  assert.equal(tsx.files[0].status, 'UNSUPPORTED');
  assert.equal(tsx.coverage.jsx, 'UNSUPPORTED');
  assert.equal(tsx.executed, false);
  assert.throws(() => resolveSubmittedTypeScriptDependencies([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});
