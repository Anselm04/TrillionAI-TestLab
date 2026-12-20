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
