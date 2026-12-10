import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedSymbols} from '../src/typescript-submitted-symbols.js';
import {summarizeSyntacticDataFlow} from '../src/typescript-syntactic-dataflow.js';

const library = 'export function read(value: number): number { return value; }\n';

test('joins an imported name and a direct alias with the exported origin', () => {
  const files = [
    {
      path: 'src/app.ts',
      source: [
        'import { read } from "./lib";',
        'export function use(value: number): number {',
        '  const load = read;',
        '  return load(value);',
        '}',
        '',
      ].join('\n'),
    },
    {path: 'src/lib.ts', source: library},
  ];
  const result = summarizeSubmittedSymbols(files);
  const pinned = summarizeSyntacticDataFlow(files[0].source, 'src/app.ts');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.hostFilesystem, 'NOT_READ');
  assert.equal(result.coverage.objectFields, 'NOT_MODELED');
  assert.equal(result.coverage.pinnedDataFlow, 'NOT_MUTATED');
  assert.equal(pinned.coverage.aliases, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  const imported = result.reads.find(read => read.name === 'read' && read.status === 'IMPORTED');
  const alias = result.reads.find(read => read.name === 'load' && read.status === 'ALIAS_OF_IMPORT');
  assert.equal(imported.originPath, 'src/lib.ts');
  assert.equal(imported.originName, 'read');
  assert.equal(alias.originPath, 'src/lib.ts');
  assert.equal(alias.originName, 'read');
  assert.equal(result.reads.find(read => read.name === 'value').status, 'INTRA_FILE');
});

test('resolves a namespace field and does not treat an assignment as a stable alias', () => {
  const result = summarizeSubmittedSymbols([
    {
      path: 'src/app.ts',
      source: [
        'import * as ns from "./lib";',
        'export function use(value: number): number {',
        '  let load = ns.read;',
        '  load = value;',
        '  return ns.read(value);',
        '}',
        '',
      ].join('\n'),
    },
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(result.executed, false);
  const field = result.fields.find(item => item.property === 'read');
  assert.equal(field.status, 'EXPORTED');
  assert.equal(field.originPath, 'src/lib.ts');
  assert.equal(result.reads.some(read => read.name === 'load' && read.status === 'ALIAS_OF_IMPORT'), false);
  assert.throws(() => summarizeSubmittedSymbols([{path: '../escape.ts', source: library}]));
});
