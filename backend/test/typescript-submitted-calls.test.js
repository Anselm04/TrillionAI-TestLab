import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {summarizeSubmittedCalls} from '../src/typescript-submitted-calls.js';

const library = 'export function read(value: number): number { return value; }\n';

test('resolves a direct call across a submitted import', () => {
  const result = summarizeSubmittedCalls([
    {
      path: 'src/app.ts',
      source: [
        'import { read } from "./lib";',
        'export function use(value: number): number {',
        '  return read(value);',
        '}',
        '',
      ].join('\n'),
    },
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.calls, 'DIRECT_IDENTIFIER_ONLY');
  assert.equal(result.coverage.methods, 'NOT_MODELED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.status, 'RESOLVED');
  const call = result.directCalls.find(item => item.callee === 'read');
  assert.equal(call.status, 'RESOLVED');
  assert.equal(call.fromFunction, 'use');
  assert.equal(call.toPath, 'src/lib.ts');
  assert.equal(call.toFunction, 'read');
  assert.ok(result.expansions.some(item => item.name === 'read' && item.status === 'REACHED'));
});

test('stops a recursive expansion and does not follow a callback', () => {
  const cycle = summarizeSubmittedCalls([
    {
      path: 'src/cycle.ts',
      source: [
        'export function left(): number { return right(); }',
        'export function right(): number { return left(); }',
        '',
      ].join('\n'),
    },
  ]);
  assert.equal(cycle.executed, false);
  assert.equal(cycle.status, 'RESOLVED');
  assert.ok(cycle.expansions.some(item => item.status === 'CYCLE'));

  const files = [];
  for (let index = 0; index <= 9; index += 1) {
    const body = index === 9 ? 'return 1;' : `return a${index + 1}();`;
    files.push({path: `src/a${index}.ts`, source: `export function a${index}(): number { ${body} }\n`});
  }
  files[0].source = `import { a1 } from "./a1";\n${files[0].source}`;
  for (let index = 1; index < 9; index += 1) {
    files[index].source = `import { a${index + 1} } from "./a${index + 1}";\n${files[index].source}`;
  }
  const deep = summarizeSubmittedCalls(files);
  assert.ok(deep.expansions.some(item => item.status === 'DEPTH_LIMIT'));
  assert.equal(deep.directCalls.some(item => item.status !== 'RESOLVED'), false);

  const indirect = summarizeSubmittedCalls([
    {
      path: 'src/hook.ts',
      source: 'export function use(callback: () => number): number { return callback(); }\n',
    },
  ]);
  assert.equal(indirect.directCalls[0].status, 'PARAMETER_NOT_FOLLOWED');
  assert.equal(indirect.status, 'UNRESOLVED_REMAINS');
  const method = summarizeSubmittedCalls([
    {path: 'src/box.ts', source: 'export function use(box: { read(): number }): number { return box.read(); }\n'},
  ]);
  assert.equal(method.directCalls[0].status, 'INDIRECT_NOT_MODELED');
});
