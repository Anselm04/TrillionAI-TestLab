import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {extractJavaScriptDeclarations} from '../src/javascript-syntax.js';
import {parseJavaScriptGrammar} from '../src/javascript-grammar.js';

const hash = value => createHash('sha256').update(value).digest('hex');

test('parses JavaScript syntax the bounded scan rejects, without executing it', () => {
  const source = [
    'const {left, right} = {left: 1, right: 2};',
    'export function add(value) { if (value) throw new Error("executed"); return value; }',
    'import names from "./names.js";',
    'void import("./literal.js");',
    'throw new Error("executed");',
    '',
  ].join('\n');
  const bounded = extractJavaScriptDeclarations(source, 'src/sample.js');
  assert.equal(bounded.parseStatus, 'UNSUPPORTED');
  const parsed = parseJavaScriptGrammar(source, 'src/sample.js');
  assert.equal(parsed.parseStatus, 'PARSED');
  assert.equal(parsed.executed, false);
  assert.equal(parsed.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(parsed.coverage.grammar, 'TYPESCRIPT_6.0.3_JAVASCRIPT_SYNTAX');
  assert.equal(parsed.coverage.ecma262, 'NOT_THE_OFFICIAL_GRAMMAR');
  assert.equal(parsed.coverage.typeChecking, 'NOT_IMPLEMENTED');
  assert.equal(parsed.coverage.jsx, 'UNSUPPORTED');
  assert.deepEqual(parsed.completedCapabilities, ['DECLARATIONS', 'IMPORTS', 'DECLARATION_RANGES']);
  assert.deepEqual(parsed.symbols.map(item => item.name), ['left', 'right', 'add', 'names']);
  assert.equal(parsed.symbols.find(item => item.name === 'add').exported, true);
  assert.ok(parsed.dependencies.some(item => item.specifier === './names.js' && item.kind === 'import'));
  assert.ok(parsed.dependencies.some(item => item.specifier === './literal.js' && item.kind === 'dynamic-import'));
  assert.equal(parsed.sourceSha256, hash(source));
});

test('rejects JSX, TypeScript syntax, unsafe paths and syntax errors', () => {
  const jsx = parseJavaScriptGrammar('export const view = <div/>;\n', 'src/view.jsx');
  assert.equal(jsx.parseStatus, 'UNSUPPORTED');
  assert.equal(jsx.symbols.length, 0);
  const typed = parseJavaScriptGrammar('export interface Box { value: number }\n', 'src/box.js');
  assert.equal(typed.parseStatus, 'FAILED');
  assert.equal(typed.symbols.length, 0);
  assert.equal(typed.executed, false);
  const extended = parseJavaScriptGrammar('export class Holder extends Object { method() { return 1; } }\n', 'src/holder.js');
  assert.equal(extended.parseStatus, 'PARSED');
  assert.equal(extended.symbols[0].name, 'Holder');
  assert.equal(extended.symbols.some(item => item.name === 'method'), false);
  const broken = parseJavaScriptGrammar('export function (\n', 'src/broken.js');
  assert.equal(broken.parseStatus, 'FAILED');
  assert.equal(broken.symbols.length, 0);
  assert.throws(() => parseJavaScriptGrammar('export const value = 1;\n', '../escape.js'));
});

test('worker parses stdin as data and does not execute it', () => {
  const source = 'export function stop() { process.exit(9); }\n';
  const request = JSON.stringify({
    schemaVersion: 1, path: 'src/stop.js', revisionSha256: 'a'.repeat(64),
    sourceSha256: hash(source), sourceBase64: Buffer.from(source).toString('base64'),
  });
  const child = spawnSync(process.execPath, ['tools/javascript-grammar-worker.mjs'], {
    cwd: new URL('..', import.meta.url), input: request, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr);
  const result = JSON.parse(child.stdout);
  assert.equal(result.parseStatus, 'PARSED');
  assert.equal(result.symbols[0].name, 'stop');
  assert.equal(result.executed, false);
  assert.equal(result.coverage.grammar, 'TYPESCRIPT_6.0.3_JAVASCRIPT_SYNTAX');
});
