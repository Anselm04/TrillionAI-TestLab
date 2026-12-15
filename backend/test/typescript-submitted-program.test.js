import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedProgram} from '../src/typescript-submitted-program.js';
import {summarizeSyntacticReachability} from '../src/typescript-syntactic-reachability.js';

test('composes submitted-set analyses without catalog semantic analysis', () => {
  const app = [
    'import { read } from "./lib.js";',
    'export function use(value: number): number {',
    '  if (false) return read(0);',
    '  return read(value);',
    '}',
    '',
  ].join('\n');
  const files = [
    {path: 'src/app.ts', source: app},
    {path: 'src/lib.ts', source: 'export function read(value: number): number { return value; }\n'},
  ];
  const result = summarizeSubmittedProgram(files);
  const pinned = summarizeSyntacticReachability(app, 'src/app.ts');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.catalogSemanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.wholeProgram, 'BOUNDED_COMPOSITION');
  assert.equal(result.coverage.hostFilesystem, 'NOT_READ');
  assert.equal(result.coverage.libTypes, 'OMITTED');
  assert.equal(result.status, 'BOUNDED');
  assert.equal(result.typeCheck.typeStatus, 'CHECKED');
  assert.equal(result.typeCheck.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.calls.directCalls, 2);
  assert.equal(result.dependencies.reExports, 'BOUNDED_RELATIVE');
  const appConditions = result.conditions.find(item => item.path === 'src/app.ts');
  assert.ok(appConditions.suppressedEdges > 0);
  assert.equal(appConditions.pinnedConstantConditions, 'NOT_DECIDED');
  assert.equal(pinned.coverage.constantConditions, 'NOT_DECIDED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
});
