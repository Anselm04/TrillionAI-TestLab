import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedObjectFields} from '../src/typescript-submitted-object-fields.js';
import {summarizeSubmittedSymbols} from '../src/typescript-submitted-symbols.js';

test('reads a literal field of an imported const object', () => {
  const files = [
    {
      path: 'src/app.ts',
      source: [
        'import { box } from "./lib";',
        'export function use(): number { return box.value; }',
        '',
      ].join('\n'),
    },
    {path: 'src/lib.ts', source: 'export const box = { value: 1, read: (value: number): number => value };\n'},
  ];
  const before = summarizeSubmittedSymbols(files);
  const result = summarizeSubmittedObjectFields(files);
  const after = summarizeSubmittedSymbols(files);
  assert.deepEqual(before.reads, after.reads);
  assert.equal(before.coverage.objectFields, 'NOT_MODELED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.pinnedSymbols, 'NOT_MUTATED');
  assert.equal(result.coverage.locals, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  const read = result.reads.find(item => item.property === 'value');
  assert.equal(read.status, 'FIELD');
  assert.equal(read.literal, '1');
  assert.equal(read.originPath, 'src/lib.ts');
  assert.equal(read.originName, 'box');
  assert.equal(result.objects.find(object => object.name === 'box').properties.find(item => item.name === 'read').valueKind, 'FUNCTION');
});

test('does not treat a property assignment or a local object as a stable field', () => {
  const unstable = summarizeSubmittedObjectFields([
    {path: 'src/app.ts', source: 'export const box = { value: 1 };\nbox.value = 2;\nexport function use(): number { return box.value; }\n'},
  ]);
  assert.equal(unstable.reads[0].status, 'UNSTABLE');
  assert.equal(unstable.status, 'UNRESOLVED_REMAINS');
  const local = summarizeSubmittedObjectFields([
    {path: 'src/app.ts', source: 'export function use(value: number): number { const box = { value }; return box.value; }\n'},
  ]);
  assert.deepEqual(local.reads, []);
  assert.equal(local.coverage.locals, 'NOT_MODELED');
  assert.throws(() => summarizeSubmittedObjectFields([{path: '../escape.ts', source: 'export const box = { value: 1 };\n'}]));
});
