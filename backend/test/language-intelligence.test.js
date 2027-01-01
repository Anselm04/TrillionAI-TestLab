import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {identifySourceLanguage,listLanguageCatalog} from '../src/language-intelligence.js';

test('catalog covers the locked initial programming, markup, configuration and hardware families',()=>{
  const ids=new Set(listLanguageCatalog().map(x=>x.id));
  for(const id of ['c','cpp','rust','assembly','zig','ada','javascript','typescript','dart','html','css','webassembly','go','java','kotlin','csharp','scala','php','ruby','python','julia','r','matlab','shell','powershell','swift','objective-c','haskell','elixir','erlang','ocaml','fsharp','clojure','sql','graphql','terraform','yaml','dockerfile','protobuf','solidity','vyper','lua','fortran','cobol','verilog','vhdl','systemverilog']) assert.ok(ids.has(id),id);
});

test('the committed mandatory LANG-01–LANG-50 register retains every unique requirement',()=>{
  const register=readFileSync(new URL('../../docs/UNIVERSAL_LANGUAGE_SEMANTIC_INTELLIGENCE.md',import.meta.url),'utf8');
  const rows=[...register.matchAll(/^\| (LANG-\d{2}) \| ([^|]+) \| ([^|]+) \|/gm)];
  const expected=Array.from({length:50},(_,index)=>'LANG-'+String(index+1).padStart(2,'0'));
  assert.deepEqual(rows.map(row=>row[1]).sort(),expected);
  assert.ok(rows.every(row=>row[2].trim().length>0&&row[3].trim().length>0));
});

test('identifies unambiguous source extensions without claiming semantic analysis',()=>{
  const result=identifySourceLanguage({path:'src/main.ts',bytes:'export const answer: number = 42;'});
  assert.equal(result.status,'IDENTIFIED');
  assert.equal(result.language,'typescript');
  assert.equal(result.languageVersion,'NOT_DETERMINED');
  assert.equal(result.framework,'NOT_DETERMINED');
  assert.equal(result.sourcePath,'src/main.ts');
  assert.equal(result.sourceBytes,Buffer.byteLength('export const answer: number = 42;'));
  assert.equal(result.sourceSha256,createHash('sha256').update('export const answer: number = 42;').digest('hex'));
});

test('keeps ambiguous extensions unresolved',()=>{
  const result=identifySourceLanguage({path:'include/types.h',bytes:'#pragma once\n'});
  assert.equal(result.status,'CONFLICT');
  assert.deepEqual(new Set(result.candidates),new Set(['c','cpp']));
  assert.equal(result.language,null);
});

test('does not silently resolve Objective-C and MATLAB .m ambiguity',()=>{
  const result=identifySourceLanguage({path:'src/entry.m',bytes:'function y = entry(x)\n'});
  assert.equal(result.status,'CONFLICT');
  assert.deepEqual(new Set(result.candidates),new Set(['matlab','objective-c']));
});

test('uses an interpreter shebang when extension is absent',()=>{
  const result=identifySourceLanguage({path:'scripts/check',bytes:'#!/usr/bin/env python3\nprint("ok")\n'});
  assert.equal(result.status,'IDENTIFIED');
  assert.equal(result.language,'python');
  assert.equal(result.evidence[0].kind,'SHEBANG');
});

test('reports extension and interpreter conflicts instead of guessing',()=>{
  const result=identifySourceLanguage({path:'scripts/check.js',bytes:'#!/usr/bin/env python3\nprint("ok")\n'});
  assert.equal(result.status,'CONFLICT');
  assert.deepEqual(new Set(result.candidates),new Set(['javascript','python']));
});

test('classifies the shebang interpreter rather than a path in its arguments',()=>{
  const source = bytes => identifySourceLanguage({path:'scripts/check',bytes});
  assert.equal(source('#!/usr/bin/env -S /usr/local/bin/python3 /opt/check.js\n').language,'python');
  assert.equal(source('#!/usr/local/bin/python3 /opt/check.js\n').language,'python');
  assert.equal(source('#!/usr/bin/env custom-python3\n').status,'UNIDENTIFIED');
  assert.equal(source('#!/usr/bin/env deno run\n').status,'UNIDENTIFIED');
  const js = identifySourceLanguage({path:'scripts/check.js',bytes:'#!/usr/bin/env deno run\n'});
  assert.equal(js.language,'javascript');
  assert.deepEqual(js.evidence.map(entry=>entry.kind),['FILE_EXTENSION']);
});

test('accepts a valid UTF-8 source when its bounded prefix ends within a character',()=>{
  const bytes = Buffer.concat([Buffer.alloc(8191,0x20),Buffer.from('界\n')]);
  assert.equal(identifySourceLanguage({path:'src/main.ts',bytes}).language,'typescript');
  assert.equal(identifySourceLanguage({path:'src/main.ts',bytes:bytes.subarray(0,8192)}).status,'UNIDENTIFIED');
});

test('recognises WebAssembly from its binary magic',()=>{
  const result=identifySourceLanguage({path:'module.bin',bytes:Buffer.from([0,0x61,0x73,0x6d,1,0,0,0])});
  assert.equal(result.status,'IDENTIFIED');
  assert.equal(result.language,'webassembly');
  assert.equal(result.sourceKind,'BINARY');
});

test('rejects WebAssembly magic that conflicts with a source extension',()=>{
  const result=identifySourceLanguage({path:'module.js',bytes:Buffer.from([0,0x61,0x73,0x6d,1,0,0,0])});
  assert.equal(result.status,'CONFLICT');
  assert.deepEqual(new Set(result.candidates),new Set(['javascript','webassembly']));
});

test('leaves SQL dialect and assembly architecture explicitly unresolved',()=>{
  const sql=identifySourceLanguage({path:'schema.sql',bytes:'SELECT 1;'});
  const asm=identifySourceLanguage({path:'boot.s',bytes:'.global _start\n'});
  assert.equal(sql.dialect,'UNKNOWN_SQL_DIALECT');
  assert.equal(asm.dialect,'ARCHITECTURE_REQUIRED');
});

test('rejects malformed paths, unsupported declarations and oversized input',()=>{
  assert.throws(()=>identifySourceLanguage({path:'../escape.py',bytes:'pass'}),/canonical relative/);
  assert.throws(()=>identifySourceLanguage({path:'x.py',bytes:'pass',declaredLanguage:'made-up'}),/supported identification catalog/);
  assert.throws(()=>identifySourceLanguage({path:'x.py',bytes:Buffer.alloc(64*1024*1024+1)}),/64 MiB/);
});

test('validates declared language metadata before binary fast paths',()=>{
  assert.throws(()=>identifySourceLanguage({
    path:'module.bin',
    bytes:Buffer.from([0,0x61,0x73,0x6d,1,0,0,0]),
    declaredLanguage:'not-a-language'
  }),/supported identification catalog/);
});

test('unknown extensions remain unknown rather than being inferred from arbitrary text',()=>{
  const result=identifySourceLanguage({path:'src/unknown.ext',bytes:'definitely looks like code'});
  assert.equal(result.status,'UNIDENTIFIED');
  assert.equal(result.language,null);
});

// Explicit expectations keep a catalog edit from silently changing its oracle.
// MATLAB and Objective-C require independent metadata for these positive cases.
const samples = [
  ['c', 'main.c', 'int main(void) { return 0; }'],
  ['cpp', 'main.cpp', 'int main() { return 0; }'],
  ['rust', 'main.rs', 'fn main() {}'],
  ['assembly', 'entry.S', '.text\nentry:\n  ret\n'],
  ['zig', 'main.zig', 'pub fn main() void {}'],
  ['ada', 'main.adb', 'procedure Main is begin null; end Main;'],
  ['javascript', 'app.mjs', 'export const value = 1;'],
  ['typescript', 'app.ts', 'export const value: number = 1;'],
  ['dart', 'app.dart', 'void main() {}'],
  ['html', 'index.html', '<!doctype html><title>Demo</title>'],
  ['css', 'style.css', 'body { color: red }'],
  ['webassembly', 'module.wat', '(module)'],
  ['go', 'main.go', 'package main\nfunc main() {}'],
  ['java', 'Main.java', 'class Main {}'],
  ['kotlin', 'main.kt', 'fun main() {}'],
  ['csharp', 'Main.cs', 'class Program { static void Main() {} }'],
  ['scala', 'Main.scala', 'object Main {}'],
  ['php', 'home.php', '<?php echo 1;'],
  ['ruby', 'entry.rb', 'puts 1'],
  ['python', 'entry.py', 'print(1)'],
  ['julia', 'entry.jl', 'println(1)'],
  ['r', 'entry.R', 'print(1)'],
  ['matlab', 'matlab-sample', 'function y = twice(x)\n y = 2*x;\nend', 'matlab'],
  ['shell', 'entry.sh', '#!/bin/sh\nexit 0'],
  ['powershell', 'entry.ps1', 'Write-Output 1'],
  ['swift', 'entry.swift', 'print(1)'],
  ['objective-c', 'objc-sample', '@interface Sample\n@end', 'objective-c'],
  ['haskell', 'Main.hs', 'main = print 1'],
  ['elixir', 'entry.exs', 'IO.puts(1)'],
  ['erlang', 'entry.erl', '-module(entry).'],
  ['ocaml', 'entry.ml', 'let x = 1'],
  ['fsharp', 'entry.fsx', 'let x = 1'],
  ['clojure', 'entry.clj', '(def x 1)'],
  ['sql', 'init.sql', 'SELECT 1;'],
  ['graphql', 'read.gql', 'query { name }'],
  ['terraform', 'main.tf', 'variable "name" {}'],
  ['yaml', 'app.yaml', 'value: 1'],
  ['dockerfile', 'Containerfile.dev', 'FROM scratch'],
  ['protobuf', 'item.proto', 'syntax = "proto3";\nmessage Item {}'],
  ['solidity', 'main.sol', 'contract Main {}'],
  ['vyper', 'main.vy', '@external\ndef main():\n    pass'],
  ['lua', 'entry.lua', 'print(1)'],
  ['fortran', 'main.f90', 'program main\nend program main'],
  ['cobol', 'main.cbl', '       IDENTIFICATION DIVISION.\n       PROGRAM-ID. MAIN.'],
  ['verilog', 'main.v', 'module main; endmodule'],
  ['vhdl', 'main.vhd', 'entity main is end entity main;'],
  ['systemverilog', 'main.sv', 'module main(input logic a); endmodule'],
];

test('the positive and negative source fixtures cover every registration exactly once', () => {
  assert.equal(samples.length, 47);
  assert.deepEqual(samples.map(([language]) => language).sort(), listLanguageCatalog().map(item => item.id).sort());
});

for (const [language, name, bytes, declaredLanguage] of samples) {
  test('LANG-01 identifies ' + language + ' and retains contradictory evidence', () => {
    const input = {path: 'sample/' + name, bytes, declaredLanguage};
    const found = identifySourceLanguage(input);
    assert.equal(found.status, 'IDENTIFIED');
    assert.equal(found.language, language);
    assert.equal(found.framework, 'NOT_DETERMINED');
    assert.equal(found.sourceSha256, createHash('sha256').update(bytes).digest('hex'));
    const conflict = identifySourceLanguage(language === 'python'
      ? {...input, declaredLanguage: 'javascript'}
      : declaredLanguage ? {...input, path: 'sample/' + name + '.py'} : {...input, declaredLanguage: 'python'});
    assert.equal(conflict.status, 'CONFLICT');
    assert.equal(conflict.language, null);
    assert.ok(conflict.candidates.includes(language));
    assert.equal(conflict.languageVersion, 'NOT_DETERMINED');
    assert.equal(conflict.dialect, 'NOT_DETERMINED');
    const binary = identifySourceLanguage({...input, bytes: bytes + '\0'});
    assert.equal(binary.sourceKind, 'NON_TEXT');
    assert.equal(binary.status, 'UNIDENTIFIED');
  });
}

test('non-text tails cannot be hidden beyond the prefix or by an explicit declaration', () => {
  const prefix = Buffer.alloc(8192, 0x20);
  for (const tail of [[0], [0xff], [0xe2, 0x82], [0xc0, 0xaf], [0xed, 0xa0, 0x80]]) {
    const bytes = Buffer.concat([prefix, Buffer.from(tail)]);
    const result = identifySourceLanguage({path: 'app.js', bytes, declaredLanguage: 'javascript'});
    assert.equal(result.status, 'UNIDENTIFIED');
    assert.equal(result.sourceKind, 'NON_TEXT');
    assert.equal(result.sourceBytes, bytes.length);
    assert.equal(result.sourceSha256, createHash('sha256').update(bytes).digest('hex'));
    assert.deepEqual(result.candidates, []);
  }
  assert.throws(() => identifySourceLanguage({path: 'bad.ts', bytes: '\ud800'}), /UTF-8/);
  assert.throws(() => identifySourceLanguage({path: 'dir/line\nname.ts', bytes: 'x'}), /canonical relative/);
});

test('bounded interpreter evidence distinguishes the requested target from an installed version', () => {
  for (const [command, language, version] of [
    ['/usr/bin/python3.12', 'python', '3.12'], ['/usr/bin/env -S lua5.4 -E', 'lua', '5.4'],
    ['/usr/bin/env php8.2', 'php', '8.2'], ['/usr/bin/ruby3.3', 'ruby', '3.3'],
  ]) {
    const result = identifySourceLanguage({path: 'script', bytes: '#!' + command + '\r\n'});
    assert.equal(result.language, language);
    assert.deepEqual(result.evidence.at(-1), {kind: 'REQUESTED_INTERPRETER_VERSION', value: version});
    assert.equal(result.languageVersion, 'NOT_DETERMINED');
  }
  for (const [command, language] of [
    ['escript', 'erlang'], ['elixir', 'elixir'], ['runghc', 'haskell'], ['ocaml', 'ocaml'], ['clojure', 'clojure'],
  ]) {
    assert.equal(identifySourceLanguage({path: 'script', bytes: '#!/usr/bin/env ' + command + '\n'}).language, language);
  }
  for (const command of [
    'python3.12dev', 'php8.0-wrapper', 'lua...', 'env -S', 'bun', 'python3' + ' '.repeat(8192),
    'env PATH=/bin/python ruby', 'env -S --chdir=/bin/python ruby', 'env -S python3.12.2.5',
    'env python9999999999999999', 'env node\r/bin/bash',
  ]) {
    assert.equal(identifySourceLanguage({path: 'script', bytes: '#!/bin/' + command + '\n'}).status, 'UNIDENTIFIED');
  }
});

test('explicit first-line dialect and version evidence is limited to an unambiguous source family', () => {
  const identify = (path, bytes) => identifySourceLanguage({path, bytes});
  assert.equal(identify('run', '#!/usr/bin/env bash\n').dialect, 'bash');
  assert.equal(identify('run', '#!/bin/sh\n').dialect, 'NOT_DETERMINED');
  assert.equal(identify('schema.proto', 'syntax = "proto3";\nmessage Item {}').dialect, 'proto3');
  assert.equal(identify('schema.proto', "syntax='proto2';\n").dialect, 'proto2');
  assert.equal(identify('schema.proto', '// syntax = "proto3";').dialect, 'NOT_DETERMINED');
  assert.equal(identify('schema.proto', 'syntax="proto3"; trailing').dialect, 'NOT_DETERMINED');
  assert.equal(identify('app.yml', '%YAML 1.2\r\n---\r\na: b').languageVersion, '1.2');
  for (const bytes of ['%YAML 1.3\n---\n', '%YAML 1.2\n', 'x: "%YAML 1.2"\n---\n']) {
    assert.equal(identify('app.yml', bytes).languageVersion, 'NOT_DETERMINED');
  }
  assert.equal(identify('file.unknown', '%YAML 1.2\n---\n').status, 'UNIDENTIFIED');
  const wasm = identify('app.wasm', Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]));
  assert.deepEqual(wasm.evidence.at(-1), {kind: 'BINARY_FORMAT_VERSION', value: '1'});
  assert.equal(wasm.languageVersion, 'NOT_DETERMINED');
  const conflict = identify('app.py', Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]));
  assert.equal(conflict.status, 'CONFLICT');
  assert.ok(conflict.evidence.some(item => item.kind === 'FILE_EXTENSION' && item.value === '.py'));
});
