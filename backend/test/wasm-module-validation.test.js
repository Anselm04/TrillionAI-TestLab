import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import wabt from 'wabt';
import {identifySourceLanguage} from '../src/language-intelligence.js';
import {compareSubmittedWasmInterfaces, validateWasmModule} from '../src/wasm-module-validation.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const wat = source => validateWasmModule('sample.wat', Buffer.from(source));
const header = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);

function moduleDefinition(name, text) {
  const source = Buffer.from(text);
  return {name, path: name + '.wat', source, sourceSha256: digest(source)};
}

test('WebAssembly binary magic and WAT extension identify their distinct source forms', async () => {
  assert.equal(identifySourceLanguage({path: 'empty.wasm', bytes: header}).sourceKind, 'BINARY');
  const identity = identifySourceLanguage({path: 'empty.wat', bytes: Buffer.from('(module)')});
  assert.equal(identity.language, 'webassembly');
  assert.equal(identity.sourceKind, 'TEXT');
  const binary = await validateWasmModule('empty.wasm', header);
  assert.equal(binary.status, 'VALIDATED');
  assert.equal(binary.binaryVersion, 1);
  assert.equal(binary.binarySha256, (await wat('(module)')).binarySha256);
});

test('invalid structure and versions are refused before an interface is reported', async () => {
  const futureVersion = Buffer.from(header);
  futureVersion[4] = 2;
  assert.equal((await validateWasmModule('future.wasm', futureVersion)).status, 'UNSUPPORTED_VERSION');
  assert.equal((await validateWasmModule('bad.wasm', header.subarray(0, 6))).diagnostics[0].code, 'WASM_HEADER_TRUNCATED');
  const invalid = await validateWasmModule('bad.wasm', Buffer.concat([header, Buffer.from([1, 2, 0])]));
  assert.equal(invalid.status, 'INVALID');
  assert.equal(invalid.diagnostics[0].code, 'INVALID_WASM');
  assert.deepEqual(invalid.exports, []);
  await assert.rejects(validateWasmModule('huge.wasm', Buffer.alloc(65537)), /Bounded WebAssembly/);
});

test('WABT reports precise name and type diagnostics for faulty WAT', async () => {
  const source = '(module\n  (func (result i32) f32.const 7))';
  const bad = await wat(source);
  const [finding] = bad.diagnostics;
  assert.equal(bad.status, 'INVALID');
  assert.match(finding.message, /type mismatch/);
  assert.equal(Buffer.from(source).subarray(finding.startByte, finding.startByte + 9).toString(), 'f32.const');
  assert.match((await wat('(module (func (call $missing)))')).diagnostics[0].message, /undefined function/);
  assert.equal((await validateWasmModule('bad.wat', Buffer.from([255]))).diagnostics[0].code, 'WAT_REQUIRES_UTF8');
});

test('module validation lists interfaces without instantiating a trapping start function', async () => {
  const report = await wat('(module (import "env" "run" (func $run)) (func $start unreachable) (start $start) (export "run" (func $run)))');
  assert.equal(report.status, 'VALIDATED');
  assert.equal(report.instantiated, false);
  assert.equal(report.executed, false);
  assert.deepEqual(report.imports, [{module: 'env', name: 'run', kind: 'function'}]);
  assert.deepEqual(report.exports, [{name: 'run', kind: 'function'}]);
});

test('interface comparison checks immutable names and external kinds without claiming linkability', async () => {
  const consumer = moduleDefinition('consumer', '(module (import "math" "add" (func (param i32 i32) (result i32))))');
  const compare = modules => compareSubmittedWasmInterfaces({revisionSha256: digest('revision'), modules});
  const matching = await compare([consumer, moduleDefinition('math',
    '(module (func (export "add") (param i32 i32) (result i32) i32.const 0))')]);
  assert.equal(matching.status, 'DECLARED_NAMES_AND_KINDS_MATCH');
  assert.equal(matching.signatures, 'NOT_CHECKED');
  assert.equal(matching.references[0].status, 'NAME_AND_KIND_MATCH');
  for (const [definition, status] of [
    ['(module (global (export "add") i32 (i32.const 7)))', 'KIND_MISMATCH'],
    ['(module (func (export "other")))', 'EXPORT_MISSING'],
    ['(module (func (result i32) f64.const 7))', 'DECLARED_PROVIDER_INVALID'],
  ]) {
    const report = await compare([consumer, moduleDefinition('math', definition)]);
    assert.equal(report.status, 'UNRESOLVED');
    assert.equal(report.references[0].status, status);
  }
  assert.equal((await compare([consumer])).references[0].status, 'EXTERNAL_NOT_FOLLOWED');
  await assert.rejects(compare([{...consumer, sourceSha256: digest('different')}]), /digest mismatch/);
});

test('WABT independently accepts the registered binary and rejects a truncated section', async () => {
  // The hand-authored core module exports one i32-returning function.
  const valid = Buffer.from('0061736d010000000105016000017f03020100070501016600000a0601040041070b', 'hex');
  const toolkit = await wabt();
  const reference = toolkit.readWasm(Uint8Array.from(valid), {check: true});
  try {
    reference.validate();
    assert.deepEqual((await validateWasmModule('constant.wasm', valid)).exports, [{name: 'f', kind: 'function'}]);
  } finally {
    reference.destroy();
  }

  const truncated = valid.subarray(0, -1);
  assert.throws(() => toolkit.readWasm(Uint8Array.from(truncated), {check: true}));
  assert.equal((await validateWasmModule('truncated.wasm', truncated)).status, 'INVALID');
});

test('submitted wasm bytes record import and export section spans', async () => {
  const api = await wabt();
  const parsed = api.parseWat('answer.wat', '(module (func (export "answer") (result i32) i32.const 42))');
  const binary = Buffer.from(parsed.toBinary({canonicalize_lebs: true, write_debug_names: false}).buffer);
  parsed.destroy();
  const report = await validateWasmModule('answer.wasm', binary);
  assert.equal(report.status, 'VALIDATED');
  assert.equal(report.rangeBasis, 'SUBMITTED_BINARY');
  const exported = report.declarationRanges.find(section => section.id === 7);
  assert.equal(binary[exported.startByte], 7);
  assert.ok(exported.endByte <= binary.length);
  assert.equal((await wat('(module (func (export "answer") (result i32) i32.const 42))')).rangeBasis, 'ASSEMBLED_BINARY_NOT_SOURCE');
});

test('independent core function signatures include ordered parameters, multi-result and re-export indices', async()=>{
 const {compareSubmittedWasmFunctionSignatures}=await import('../src/wasm-module-validation.js');
 const consumer=moduleDefinition('consumer','(module (import "math" "add" (func $add (param i32 i64) (result i64 i32))) (export "alias" (func $add)))');
 const provider=moduleDefinition('math','(module (func (export "add") (param i32 i64) (result i64 i32) local.get 1 local.get 0))');
 const compare=modules=>compareSubmittedWasmFunctionSignatures({modules,revisionSha256:digest('revision')});
 const result=await compare([consumer,provider]);
 assert.equal(result.status,'DECLARED_FUNCTION_SIGNATURES_MATCH');
 assert.equal(result.instantiated,false);assert.equal(result.executed,false);
 assert.deepEqual(result.references[0].consumerSignature,{parameters:['i32','i64'],results:['i64','i32']});
 assert.deepEqual(result.references[0].providerSignature,result.references[0].consumerSignature);
 assert.deepEqual(result.modules[0].functionSignatures.exports[0].signature,result.references[0].consumerSignature);
 const altered=moduleDefinition('math','(module (func (export "add") (param i64 i32) (result i64 i32) local.get 0 local.get 1))');
 const mismatch=await compare([consumer,altered]);assert.equal(mismatch.status,'UNRESOLVED');
 assert.equal(mismatch.references[0].status,'FUNCTION_SIGNATURE_MISMATCH');
 // Only independently authored, trusted fixture modules may be instantiated
 // here; the public comparison itself never instantiates any input.
 const api=await wabt(),compile=text=>{const p=api.parseWat('fixed.wat',text);try{return new WebAssembly.Module(p.toBinary({canonicalize_lebs:true}).buffer);}finally{p.destroy();}};
 const c=compile(consumer.source.toString()),a=new WebAssembly.Instance(compile(provider.source.toString()));
 assert.deepEqual(new WebAssembly.Instance(c,{math:a.exports}).exports.alias(3,7n),[7n,3]);
 const wrong=new WebAssembly.Instance(compile(altered.source.toString()));
 assert.throws(()=>new WebAssembly.Instance(c,{math:wrong.exports}),WebAssembly.LinkError);
});
test('no signature claim for non-function imports, external providers or unsupported reference types',async()=>{
 const {compareSubmittedWasmFunctionSignatures}=await import('../src/wasm-module-validation.js');
 const compare=modules=>compareSubmittedWasmFunctionSignatures({modules,revisionSha256:digest('revision')});
 const consumer=moduleDefinition('consumer','(module (import "math" "add" (func (param i32))))');
 const nonFunction=moduleDefinition('consumer','(module (import "math" "mem" (memory 1)))');
 const provider=moduleDefinition('math','(module (memory (export "mem") 1) (func (export "add") (param i32)))');
 assert.equal((await compare([consumer])).references[0].status,'EXTERNAL_NOT_FOLLOWED');
 assert.equal((await compare([nonFunction,provider])).status,'UNRESOLVED');
 const ref=moduleDefinition('consumer','(module (import "math" "add" (func (param externref))))');
 const refProvider=moduleDefinition('math','(module (func (export "add") (param externref)))');
 const r=await compare([ref,refProvider]);assert.equal(r.status,'UNRESOLVED');assert.equal(r.references[0].status,'SIGNATURE_UNASSESSED');
 await assert.rejects(compare([{...consumer,sourceSha256:digest('wrong')}]),/digest mismatch/);
});

test('trace records bounded Wasm type and binding semantics without general qualification',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 const [row]=languageRequirementTrace({languageId:'webassembly'}).languages;
 for(const id of ['LANG-05','LANG-06','LANG-20']){
  const cell=row.requirements.find(r=>r.id===id);
  assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(cell.evidence.find(e=>e.profileId==='wasm-numeric-function-signatures').qualification,'FIXTURE_QUALIFIED');
 }
 assert.equal(row.customerRunStatus,'NOT_EXECUTED');
});
