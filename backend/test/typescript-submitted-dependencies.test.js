import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {resolveSubmittedJavaScriptAndTypeScriptDependencies, resolveSubmittedTypeScriptDependencies} from '../src/typescript-submitted-dependencies.js';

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
  assert.equal(result.coverage.reExports, 'BOUNDED_RELATIVE');
  assert.equal(result.coverage.reExportDepth, 8);
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  const imported = result.files[0].imports[0];
  assert.equal(imported.status, 'RESOLVED_SUBMITTED');
  assert.equal(imported.resolvedPath, 'src/lib.ts');
  assert.deepEqual(imported.names, [{
    local: 'read', exported: 'read', alias: false, status: 'EXPORTED', originPath: 'src/lib.ts', originName: 'read',
  }]);
});

test('follows a named re-export and keeps unbound specifiers unresolved', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {
      path: 'src/app.ts',
      source: [
        'import { readFile } from "node:fs";',
        'import { missing } from "./absent";',
        'import { forwarded } from "./barrel";',
        'export const value = String(readFile);',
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
  assert.equal(barrel.names[0].status, 'RE_EXPORTED');
  assert.equal(barrel.names[0].alias, false);
  assert.equal(barrel.names[0].originPath, 'src/lib.ts');
  assert.equal(barrel.names[0].originName, 'read');
  const barrelEdge = result.files[1].imports[0];
  assert.equal(barrelEdge.status, 'RE_EXPORTED');
  assert.equal(barrelEdge.resolvedPath, 'src/lib.ts');
});

test('records an import alias and a caller-bound bare specifier', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {path: 'src/app.ts', source: 'import { read as load } from "pkg";\nexport const value = load(1);\n'},
    {path: 'src/lib.ts', source: library},
  ], {pkg: 'src/lib.ts'});
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.coverage.bareSpecifiers, 'CALLER_BOUND_OR_EXTERNAL');
  assert.equal(result.coverage.aliases, 'IMPORT_RENAME_ONLY');
  const imported = result.files[0].imports[0];
  assert.equal(imported.status, 'RESOLVED_SUBMITTED');
  assert.equal(imported.resolvedPath, 'src/lib.ts');
  assert.deepEqual(imported.names[0], {
    local: 'load', exported: 'read', alias: true, status: 'EXPORTED', originPath: 'src/lib.ts', originName: 'read',
  });
  assert.throws(() => resolveSubmittedTypeScriptDependencies(
    [{path: 'src/app.ts', source: 'export const value = 1;\n'}],
    {pkg: 'src/missing.ts'},
  ));
});

test('expands syntactic namespace fields without a shadowed binding', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {
      path: 'src/app.ts',
      source: [
        'import * as ns from "./lib";',
        'function hidden(ns: { read: number }) { return ns.read; }',
        'export const value = ns.read(1);',
        'export const text = ns.label;',
        '',
      ].join('\n'),
    },
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.coverage.namespaceFields, 'SYNTACTIC_PROPERTY_ACCESS');
  const imported = result.files[0].imports[0];
  assert.equal(imported.names[0].status, 'NAMESPACE_EXPANDED');
  assert.deepEqual(imported.names[0].fields, [
    {property: 'read', status: 'EXPORTED', originPath: 'src/lib.ts', originName: 'read'},
    {property: 'label', status: 'EXPORTED', originPath: 'src/lib.ts', originName: 'label'},
  ]);
});

test('lets a direct export win over a star and stops on a cycle or the hop bound', () => {
  const mixed = resolveSubmittedTypeScriptDependencies([
    {path: 'src/app.ts', source: 'import { read, extra } from "./mix";\nexport const value = read(extra);\n'},
    {path: 'src/mix.ts', source: 'export function read(value: number): number { return value; }\nexport * from "./other";\n'},
    {path: 'src/other.ts', source: 'export function read(value: number): number { return 0; }\nexport const extra = 1;\n'},
  ]);
  const names = mixed.files[0].imports[0].names;
  assert.equal(names[0].status, 'EXPORTED');
  assert.equal(names[0].originPath, 'src/mix.ts');
  assert.equal(names[1].status, 'RE_EXPORTED');
  assert.equal(names[1].originPath, 'src/other.ts');
  assert.equal(names[1].originName, 'extra');

  const cycle = resolveSubmittedTypeScriptDependencies([
    {path: 'src/app.ts', source: 'import { read } from "./a";\n'},
    {path: 'src/a.ts', source: 'export * from "./b";\n'},
    {path: 'src/b.ts', source: 'export * from "./a";\n'},
  ]);
  assert.equal(cycle.files[0].imports[0].names[0].status, 'CYCLE');
  assert.equal(cycle.status, 'UNRESOLVED_REMAINS');

  const deep = [{path: 'src/app.ts', source: 'import { value } from "./m0";\n'}];
  for (let hop = 0; hop <= 9; hop += 1) {
    deep.push({
      path: `src/m${hop}.ts`,
      source: hop === 9 ? 'export const value = 1;\n' : `export { value } from "./m${hop + 1}";\n`,
    });
  }
  const bounded = resolveSubmittedTypeScriptDependencies(deep);
  assert.equal(bounded.files[0].imports[0].names[0].status, 'CYCLE');
  const within = deep.filter(file => file.path !== 'src/m9.ts').map(file => file.path === 'src/m8.ts'
    ? {path: file.path, source: 'export const value = 1;\n'}
    : file);
  const accepted = resolveSubmittedTypeScriptDependencies(within);
  assert.equal(accepted.files[0].imports[0].names[0].status, 'RE_EXPORTED');
  assert.equal(accepted.files[0].imports[0].names[0].originPath, 'src/m8.ts');
});

test('resolves a type import and rejects paths that escape the submitted set', () => {
  const result = resolveSubmittedTypeScriptDependencies([
    {path: 'src/app.ts', source: 'import type { Item } from "./lib";\nexport type Use = Item;\n'},
    {path: 'src/lib.ts', source: library},
    {path: 'src/escape.ts', source: 'import { read } from "../../src/lib";\n'},
  ]);
  assert.equal(result.files[0].imports[0].names[0].status, 'TYPE_EXPORTED');
  assert.equal(result.files[0].imports[0].names[0].originPath, 'src/lib.ts');
  assert.equal(result.files[2].imports[0].status, 'UNRESOLVED');
  assert.equal(result.files[2].imports[0].resolvedPath, null);
  const tsx = resolveSubmittedTypeScriptDependencies([{path: 'src/view.tsx', source: 'export const value = 1;\n'}]);
  assert.equal(tsx.files[0].status, 'UNSUPPORTED');
  assert.equal(tsx.coverage.jsx, 'UNSUPPORTED');
  assert.equal(tsx.executed, false);
  assert.throws(() => resolveSubmittedTypeScriptDependencies([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});


test('resolves static mixed-language imports and caller-bound re-exports, and records cycles', () => {
  const result = resolveSubmittedJavaScriptAndTypeScriptDependencies([
    {path: 'src/main.ts', source: 'import {value} from "./relay.js"; import "./main"; export const x = value;'},
    {path: 'src/relay.js', source: 'export {value} from "bound";'},
    {path: 'src/leaf.mjs', source: 'import "./relay.js"; export const value = 1;'},
  ], {bound: 'src/leaf.mjs'});
  assert.equal(result.status, 'RESOLVED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.files[0].imports[0].names[0].originPath, 'src/leaf.mjs');
  assert.deepEqual(result.graph, {
    scope: 'SUBMITTED_STATIC_MODULE_DECLARATIONS',
    status: 'RECORDED',
    nodes: ['src/leaf.mjs', 'src/main.ts', 'src/relay.js'],
    edges: [
      {from: 'src/leaf.mjs', to: 'src/relay.js'},
      {from: 'src/main.ts', to: 'src/main.ts'},
      {from: 'src/main.ts', to: 'src/relay.js'},
      {from: 'src/relay.js', to: 'src/leaf.mjs'},
    ],
    cycles: [['src/leaf.mjs', 'src/relay.js'], ['src/main.ts']],
  });
});

test('keeps ambiguous star exports, dynamic imports and CommonJS outside resolved mixed evidence', () => {
  const result = resolveSubmittedJavaScriptAndTypeScriptDependencies([
    {path: 'entry.ts', source: 'import {value} from "./relay"; import("./missing.js");'},
    {path: 'relay.js', source: 'export * from "./a.js"; export * from "./b";'},
    {path: 'a.js', source: 'export const value = 1;'},
    {path: 'b.ts', source: 'export const value = 2;'},
    {path: 'legacy.cjs', source: 'module.exports = 1;'},
  ]);
  assert.equal(result.status, 'UNRESOLVED_REMAINS');
  assert.equal(result.graph.status, 'PARTIAL');
  assert.deepEqual(result.graph.cycles, []);
  assert.equal(result.files[0].imports[0].names[0].status, 'AMBIGUOUS_EXPORT');
  assert.deepEqual(result.files[0].unmodeled, ['DYNAMIC_IMPORT']);
  assert.equal(result.files.at(-1).status, 'UNSUPPORTED');
});
