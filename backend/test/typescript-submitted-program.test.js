import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedJavaScriptAndTypeScriptProgram, summarizeSubmittedProgram} from '../src/typescript-submitted-program.js';
import {summarizeSyntacticDataFlow} from '../src/typescript-syntactic-dataflow.js';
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


test('records mixed-module and shadowed local bindings alongside intra-file JavaScript flow', () => {
  const app = 'import {value} from "./lib.js"; export const use = value; export function local(value: number) { return value; }';
  const library = 'export const value = 1; export function f(flag = true) { let result = 0; if (flag) result = 1; return result; }';
  const files = [{path: 'src/app.ts', source: app}, {path: 'src/lib.js', source: library}];
  const report = summarizeSubmittedJavaScriptAndTypeScriptProgram(files);
  assert.equal(report.status, 'BOUNDED');
  assert.equal(report.executed, false);
  assert.equal(report.wholeSystem, 'NOT_ASSURED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  const reads = report.symbols.references.filter(item => item.path === 'src/app.ts' && item.name === 'value');
  assert.deepEqual(reads.map(({status, origin}) => [status, origin]), [
    ['SUBMITTED_MODULE', {path: 'src/lib.js', start: library.indexOf('value')}],
    ['LOCAL', {path: 'src/app.ts', start: app.indexOf('value: number')}],
  ]);
  assert.equal(report.coverage.crossModuleDataFlow, 'DIRECT_POSITIONAL_ARGUMENT_BINDINGS_ONLY');
  const flow = summarizeSyntacticDataFlow(library, 'src/lib.js', {includeJavaScript: true});
  assert.equal(flow.language, 'javascript');
  const result = flow.reads.find(read => read.name === 'result');
  assert.equal(result.definitionIds.length, 2);
  assert.equal(summarizeSyntacticDataFlow(library, 'src/lib.js').status, 'UNSUPPORTED');

  const unsupported = summarizeSubmittedJavaScriptAndTypeScriptProgram([
    {path: 'src/view.js', source: 'export const view = <Page/>;'},
  ]);
  assert.equal(unsupported.status, 'UNRESOLVED_REMAINS');
  assert.equal(unsupported.symbols.status, 'NOT_APPLICABLE');
  assert.deepEqual(unsupported.symbols.references, []);
  assert.equal(unsupported.flow[0].status, 'UNSUPPORTED');
});


test('binds simple cross-module arguments to declared parameters without claiming runtime dispatch', () => {
  const library = '/** @param {number} value */\nexport function read(value) { return value; }';
  const app = 'import {read as other} from "./lib.js"; const input = 2; export const given = other(input); export const literal = other(1);';
  const report = summarizeSubmittedJavaScriptAndTypeScriptProgram([
    {path: 'app.ts', source: app}, {path: 'lib.js', source: library},
  ]);
  assert.equal(report.symbols.typeCheck.status, 'CHECKED');
  assert.equal(report.symbols.coverage.runtimeDispatch, 'NOT_DECIDED');
  assert.deepEqual(report.symbols.calls.map(call => [call.status, call.target.path]), [
    ['POSITIONAL_ARGUMENTS_BOUND', 'lib.js'], ['SIGNATURE_ONLY', 'lib.js'],
  ]);
  assert.deepEqual(report.symbols.calls[0].arguments, [{
    name: 'input', start: app.indexOf('input)'), parameter: 'value', parameterStart: library.indexOf('value)'),
  }]);
  assert.deepEqual(report.symbols.calls[1].arguments, []);
});

test('mixed syntactic reaching definitions keep block-shadowed bindings separate', () => {
  const source = 'export function model(flag) { let value = 1; if (flag) { let value = 2; value = 3; } return value; }';
  const flow = summarizeSyntacticDataFlow(source, 'flow.js', {includeJavaScript: true});
  assert.equal(flow.coverage.bindingIdentity, 'SINGLE_LEXICAL_DECLARATION');
  const reads = flow.reads.filter(read => read.name === 'value');
  assert.equal(reads.length, 1);
  const outer = flow.definitions.find(definition => definition.startByte === source.indexOf('value'));
  assert.deepEqual(reads[0].definitionIds, [outer.id]);
});
