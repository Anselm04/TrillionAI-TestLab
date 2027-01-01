import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {extractTypeScriptDeclarations, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from '../src/typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const require = createRequire(import.meta.url);

test('pins the TypeScript 6.0.3 compiler implementation', () => {
  const implementation = readFileSync(require.resolve('typescript'));
  assert.equal(hash(implementation), PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
  assert.equal(PINNED_TYPESCRIPT_VERSION, '6.0.3');
});

test('extracts TypeScript declarations and imports without executing or type-checking', () => {
  const source = [
    '#!/usr/bin/env node',
    'import type { Value } from "./types";',
    'import value from "./value.js";',
    'const label = "interface Hidden {}";',
    'export interface Box<T> { value: T }',
    'export type Id = string;',
    'export enum Color { Red }',
    'export function add(left: number, right: number): number {',
    '  if (left === null) throw new Error("not executed");',
    '  return left + right;',
    '}',
    'export class Holder { method(): number { return 1 } }',
    'const answer: number = 40 + 2;',
    'namespace Demo { export const inner = 1 }',
    'export default function unnamed(): number { return answer; }',
    'const dynamic: string = "./hidden.js";',
    'void import(dynamic);',
    'void import("./literal.js");',
    '',
  ].join('\n');
  const result = extractTypeScriptDeclarations(source, 'src/sample.ts');
  assert.equal(result.parseStatus, 'PARSED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.typeChecking, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.jsx, 'UNSUPPORTED');
  assert.equal(result.coverage.grammar, 'TYPESCRIPT_6.0.3_PARSE_ONLY');
  assert.equal(result.compiler.version, '6.0.3');
  assert.deepEqual(result.completedCapabilities, ['DECLARATIONS', 'IMPORTS', 'TYPE_SYNTAX', 'DECLARATION_RANGES']);
  assert.deepEqual(result.symbols.map(item => item.name), [
    'Value', 'value', 'label', 'Box', 'Id', 'Color', 'add', 'Holder', 'answer', 'Demo', 'unnamed', 'dynamic',
  ]);
  assert.equal(result.symbols.find(item => item.name === 'Box').kind, 'interface');
  assert.equal(result.symbols.find(item => item.name === 'Value').kind, 'import-type');
  assert.equal(result.symbols.find(item => item.name === 'add').exported, true);
  assert.ok(!result.symbols.some(item => item.name === 'Hidden' || item.name === 'inner' || item.name === 'method'));
  assert.ok(result.dependencies.some(item => item.specifier === './types' && item.kind === 'import-type'));
  assert.ok(result.dependencies.some(item => item.specifier === './literal.js' && item.kind === 'dynamic-import'));
  assert.ok(result.dependencies.some(item => item.specifier === null && item.kind === 'dynamic-import' && item.resolved === false));
  const add = result.topLevelNodes.find(node => node.name === 'add');
  assert.equal(source.slice(add.startByte, add.endByte).includes('export function add'), true);
  assert.equal(result.sourceSha256, hash(source));
});

test('rejects JSX, non-TypeScript paths and unsafe paths without reporting success', () => {
  const tsx = extractTypeScriptDeclarations('export const view = 1;\n', 'src/view.tsx');
  assert.equal(tsx.parseStatus, 'UNSUPPORTED');
  assert.equal(tsx.symbols.length, 0);
  assert.equal(tsx.completedCapabilities.length, 0);
  const js = extractTypeScriptDeclarations('export const value = 1;\n', 'src/app.js');
  assert.equal(js.parseStatus, 'UNSUPPORTED');
  const jsxSyntax = extractTypeScriptDeclarations('const view = <div/>;\n', 'src/view.ts');
  assert.equal(jsxSyntax.parseStatus, 'FAILED');
  assert.equal(jsxSyntax.symbols.length, 0);
  assert.throws(() => extractTypeScriptDeclarations('export const value = 1;\n', '../escape.ts'));
  assert.throws(() => extractTypeScriptDeclarations('export const value = 1;\n', 'src/bad\n.ts'));
});

test('fails closed on syntax errors and does not keep partial symbols', () => {
  const broken = extractTypeScriptDeclarations('export function (\n', 'src/broken.ts');
  assert.equal(broken.parseStatus, 'FAILED');
  assert.equal(broken.symbols.length, 0);
  assert.equal(broken.dependencies.length, 0);
  assert.equal(broken.executed, false);
});

test('worker parses stdin as data and does not execute it', () => {
  const source = 'export function stop(): void { process.exit(9); }\n';
  const request = JSON.stringify({
    schemaVersion: 1, path: 'src/stop.ts', revisionSha256: 'a'.repeat(64),
    sourceSha256: hash(source), sourceBase64: Buffer.from(source).toString('base64'),
  });
  const child = spawnSync(process.execPath, ['tools/typescript-syntax-worker.mjs'], {
    cwd: new URL('..', import.meta.url), input: request, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(child.status, 0, child.stderr);
  const result = JSON.parse(child.stdout);
  assert.equal(result.parseStatus, 'PARSED');
  assert.equal(result.symbols[0].name, 'stop');
  assert.equal(result.executed, false);
  assert.equal(result.compiler.implementationSha256, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256);
  const invalid = spawnSync(process.execPath, ['tools/typescript-syntax-worker.mjs'], {
    cwd: new URL('..', import.meta.url),
    input: JSON.stringify({
      schemaVersion: 1, path: 'src/bad.ts', revisionSha256: 'a'.repeat(64),
      sourceSha256: hash(Buffer.from([0xff])), sourceBase64: Buffer.from([0xff]).toString('base64'),
    }),
    encoding: 'utf8', timeout: 10000,
  });
  assert.equal(invalid.status, 0, invalid.stderr);
  assert.equal(JSON.parse(invalid.stdout).parseStatus, 'FAILED');
});
