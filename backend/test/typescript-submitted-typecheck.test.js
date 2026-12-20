import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {typeCheckSubmittedJavaScriptAndTypeScript, typeCheckSubmittedTypeScript} from '../src/typescript-submitted-typecheck.js';
import {typeCheckTypeScriptFile} from '../src/typescript-syntax.js';

const library = 'export function read(value: number): number { return value; }\n';

test('typechecks a relative import inside the submitted set without reading the host', () => {
  const result = typeCheckSubmittedTypeScript([
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport const value: number = read(1);\n'},
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.coverage.typeChecking, 'SUBMITTED_SET_NO_LIB');
  assert.equal(result.coverage.hostFilesystem, 'NOT_READ');
  assert.equal(result.coverage.catalogSemanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.typeStatus, 'CHECKED');
  assert.deepEqual(result.diagnostics, []);
  assert.ok(result.coverage.omittedLibTypes > 0);
  assert.deepEqual(result.files.map(file => file.status), ['CHECKED', 'CHECKED']);
  const single = typeCheckTypeScriptFile('export const value: number = 1;\n', 'src/ok.ts');
  assert.equal(single.coverage.typeChecking, 'SINGLE_FILE_NO_LIB');
});

test('reports a cross-file type error and does not resolve an unbound specifier', () => {
  const mismatch = typeCheckSubmittedTypeScript([
    {path: 'src/app.ts', source: 'import { read } from "./lib";\nexport const value: number = read("no");\n'},
    {path: 'src/lib.ts', source: library},
  ]);
  assert.equal(mismatch.executed, false);
  assert.equal(mismatch.typeStatus, 'FAILED');
  assert.ok(mismatch.diagnostics.some(item => item.code === 2345 && item.path === 'src/app.ts'));

  const external = typeCheckSubmittedTypeScript([
    {path: 'src/app.ts', source: 'import { readFileSync } from "node:fs";\nexport const value = readFileSync("a");\n'},
  ]);
  assert.equal(external.typeStatus, 'FAILED');
  assert.ok(external.diagnostics.some(item => /cannot find name/i.test(item.message)));
  assert.equal(external.diagnostics.some(item => /root:/.test(item.message)), false);

  const escape = typeCheckSubmittedTypeScript([
    {path: 'src/escape.ts', source: 'import { read } from "../../etc/passwd";\nexport const value = read;\n'},
  ]);
  assert.equal(escape.diagnostics.some(item => item.code === 2307), true);
  assert.throws(() => typeCheckSubmittedTypeScript([{path: '../escape.ts', source: 'export const value = 1;\n'}]));
});

test('resolves a caller-bound specifier and leaves JSX unsupported', () => {
  const bound = typeCheckSubmittedTypeScript([
    {path: 'src/app.ts', source: 'import { read } from "pkg";\nexport const value: number = read(1);\n'},
    {path: 'src/lib.ts', source: library},
  ], {pkg: 'src/lib.ts'});
  assert.equal(bound.typeStatus, 'CHECKED');
  assert.equal(bound.coverage.moduleResolution, 'SUBMITTED_RELATIVE_OR_CALLER_BOUND');

  const mixed = typeCheckSubmittedTypeScript([
    {path: 'src/ok.ts', source: 'export const value: number = 1;\n'},
    {path: 'src/view.tsx', source: 'export const view = 1;\n'},
  ]);
  assert.equal(mixed.typeStatus, 'UNRESOLVED_REMAINS');
  assert.equal(mixed.coverage.jsx, 'UNSUPPORTED');
  assert.equal(mixed.files.find(file => file.path === 'src/view.tsx').status, 'UNSUPPORTED');
  assert.equal(mixed.files.find(file => file.path === 'src/ok.ts').status, 'CHECKED');
  assert.equal(typeCheckSubmittedTypeScript([{path: 'src/view.tsx', source: 'export const view = 1;\n'}]).typeStatus, 'UNSUPPORTED');
});

test('the diagnostic display budget cannot hide failed files or change the overall result', () => {
  const errors = Array.from({length: 25}, (_, i) => `export const value${i}: number = "incorrect";`).join('\n');
  const result = typeCheckSubmittedTypeScript([
    {path: 'src/a.ts', source: errors},
    {path: 'src/b.ts', source: 'export const value: boolean = 42;'},
    {path: 'src/c.ts', source: 'export const value: boolean = true;'}
  ]);
  assert.equal(result.typeStatus, 'FAILED');
  assert.equal(result.diagnostics.length, 20);
  assert.ok(result.diagnostics.every(diagnostic => diagnostic.path === 'src/a.ts'));
  assert.equal(result.coverage.omittedDiagnostics, 6);
  assert.deepEqual(result.files.map(({status}) => status), ['FAILED', 'FAILED', 'CHECKED']);
});

test('runtime extensions resolve only to matching submitted TypeScript sources or declarations', () => {
  for (const [runtime, input] of [['js', 'ts'], ['mjs', 'mts'], ['cjs', 'cts']]) {
    for (const source of [`read.${input}`, `read.d.${input}`]) {
      const result = typeCheckSubmittedTypeScript([
        {path: 'src/main.ts', source: `import { read } from "./read.${runtime}"; export const item = read('wrong');`},
        {path: 'src/' + source, source: source.includes('.d.') ? 'export function read(x: number): number;' : library},
      ]);
      assert.equal(result.typeStatus, 'FAILED');
      assert.deepEqual(result.diagnostics.map(({code}) => code), [2345]);
      assert.equal(result.coverage.hostFilesystem, 'NOT_READ');
    }
  }
  const mismatched = typeCheckSubmittedTypeScript([
    {path: 'src/main.ts', source: 'import { read } from "./read.mjs"; export const item = read(1);'},
    {path: 'src/read.ts', source: library},
  ]);
  assert.ok(mismatched.diagnostics.some(({code}) => code === 2307));
});


test('checks JSDoc types across submitted JavaScript and TypeScript modules', () => {
  const library = '/** @param {number} value */\nexport function read(value) { return value; }';
  const files = [
    {path: 'src/main.ts', source: 'import {read} from "./lib.mjs"; export const value: number = read(1);'},
    {path: 'src/lib.mjs', source: library},
  ];
  const checked = typeCheckSubmittedJavaScriptAndTypeScript(files);
  assert.equal(checked.typeStatus, 'CHECKED');
  assert.equal(checked.executed, false);
  assert.equal(checked.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(checked.coverage.hostFilesystem, 'NOT_READ');
  assert.equal(checked.coverage.typeChecking, 'SUBMITTED_SET_CHECK_JS_NO_LIB');
  const wrong = typeCheckSubmittedJavaScriptAndTypeScript([
    {...files[0], source: 'import {read} from "bound-lib"; export const value = read("wrong");'},
    files[1],
  ], {'bound-lib': 'src/lib.mjs'});
  assert.equal(wrong.typeStatus, 'FAILED');
  assert.deepEqual(wrong.diagnostics.map(({path, code}) => [path, code]), [['src/main.ts', 2345]]);
  assert.equal(typeCheckSubmittedTypeScript(files).files.find(file => file.path === 'src/lib.mjs').status, 'UNSUPPORTED');
});

test('keeps JavaScript syntax errors and type-check suppressions from producing a checked result', () => {
  for (const [source, code] of [
    ['export const x: number = 1;', 8010],
    ['export const x = <X/>;', 17004],
    ['// @ts-nocheck\nexport const x = unknownName;', 90001],
    ['// @ts-ignore\nexport const x = unknownName;', 90001],
    ['// @ts-expect-error\nexport const x = unknownName;', 90001],
  ]) {
    const result = typeCheckSubmittedJavaScriptAndTypeScript([{path: 'src/check.js', source}]);
    assert.equal(result.typeStatus, 'FAILED');
    assert.equal(result.files[0].status, 'FAILED');
    assert.ok(result.diagnostics.some(item => item.code === code));
  }
  const result = typeCheckSubmittedJavaScriptAndTypeScript([
    {path: 'src/main.js', source: 'import {read} from "testlab-unsubmitted"; export const value = read(1);'},
    {path: 'src/ui.jsx', source: 'export const view = null;'},
  ]);
  assert.equal(result.typeStatus, 'FAILED');
  assert.ok(result.diagnostics.some(item => item.code === 2307));
  assert.equal(result.files.find(file => file.path === 'src/ui.jsx').status, 'UNSUPPORTED');
});

test('rejects TypeScript suppressions in single-file, submitted-set and mixed checks', () => {
  for (const directive of ['// @ts-nocheck', '// @ts-ignore', '// @ts-expect-error']) {
    for (const extension of ['ts', 'mts', 'cts']) {
      const path = 'src/check.' + extension;
      const source = directive + '\nexport const value: number = "incorrect";';
      const single = typeCheckTypeScriptFile(source, path);
      assert.equal(single.typeStatus, 'FAILED');
      assert.ok(single.diagnostics.some(item => item.code === 90001));
      for (const routine of [typeCheckSubmittedTypeScript, typeCheckSubmittedJavaScriptAndTypeScript]) {
        const checked = routine([{path, source}, {path: 'src/other.ts', source: 'export const value: number = 42;'}]);
        assert.equal(checked.typeStatus, 'FAILED');
        assert.ok(checked.diagnostics.some(item => item.code === 90001 && item.path === path));
        assert.equal(checked.files.find(file => file.path === path).status, 'FAILED');
        assert.equal(checked.files.find(file => file.path === 'src/other.ts').status, 'CHECKED');
      }
    }
  }
});

test('compiler-recognized suppression does not confuse ordinary string data with directives', () => {
  const path = 'src/check.ts';
  const source = '// @ts-check\nexport const text: string = "// @ts-ignore";';
  assert.equal(typeCheckTypeScriptFile(source, path).typeStatus, 'CHECKED');
  assert.equal(typeCheckSubmittedTypeScript([{path, source}]).typeStatus, 'CHECKED');
  assert.equal(typeCheckSubmittedJavaScriptAndTypeScript([{path, source}]).typeStatus, 'CHECKED');
});
