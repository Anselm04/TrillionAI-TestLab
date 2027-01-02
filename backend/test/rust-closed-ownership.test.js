import assert from 'node:assert/strict';
import test from 'node:test';
import {observeClosedRustOwnership,registerRustOwnershipToolchain} from '../src/rust-closed-ownership.js';

const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const shape='struct Token { value: i32 }\n';
const accepted=shape+'pub fn probe() -> i32 { let mut first = Token { value: 7 }; let shared = &first; let n = shared.value; let exclusive = &mut first; exclusive.value = n + 1; first.value }\n';
test('closed Rust ownership rejects external mechanisms before invoking any compiler',async()=>{
 for(const source of ['#[path = "/etc/passwd"] mod x;','fn x(){ include!("/etc/passwd"); }','fn x(){std::process::exit(0);}','fn x(){unsafe {}}','extern crate p;','fn x(){ let x = "string"; }','fn x(){ loop {} }','impl Token {}','/* nested /* comment */ still */ fn x(){}','fn x(){'+ '('.repeat(55)+')'.repeat(55)+'}']){
  const r=await observeClosedRustOwnership({source,revisionSha256,expectedToolchainSha256:wrong});
  assert.equal(r.reason,'SOURCE_ADMISSION_REJECTED',source);
  assert.equal(r.executedCustomerSource,false);
 }
 assert.equal((await observeClosedRustOwnership({source:accepted,revisionSha256,expectedToolchainSha256:wrong,args:[]})).reason,'UNREGISTERED_INPUT');
 assert.equal((await observeClosedRustOwnership({source:accepted,revisionSha256,expectedToolchainSha256:wrong,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
test('real Rust compiler distinguishes nonlexical borrow success, move/reborrow/lifetime errors and other compilation errors',{skip:process.env.TESTLAB_SYSTEMS_COMPILERS!=='1',timeout:300000},async()=>{
 const tool=await registerRustOwnershipToolchain(),input={revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const cases=[
  [accepted,'COMPILER_ACCEPTED',null,null],
  [shape+'pub fn probe() -> i32 { let first = Token { value: 7 }; let second = first; first.value + second.value }','OWNERSHIP_REJECTED','E0382','first.value'],
  [shape+'pub fn probe() -> i32 { let mut first = Token { value: 7 }; let shared = &first; let exclusive = &mut first; shared.value + exclusive.value }','OWNERSHIP_REJECTED','E0502','&mut first'],
  [shape+'pub fn probe() -> i32 { let mut first = Token { value: 7 }; let a = &mut first; let b = &mut first; a.value + b.value }','OWNERSHIP_REJECTED','E0499','&mut first'],
  ['pub fn probe() -> i32 { let reference; { let value = 7; reference = &value; } *reference }','OWNERSHIP_REJECTED','E0597','value'],
  ['pub fn probe() -> i32 { true }','COMPILER_REJECTED','E0308','true']
 ];
 for(const [source,status,code,primary] of cases){
  const r=await observeClosedRustOwnership({...input,source});
  assert.equal(r.status,status,JSON.stringify(r));assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);
  if(code){
   const d=r.observation.diagnostics.find(x=>x.code===code);assert.ok(d,JSON.stringify(r));
   assert.ok(d.spans.some(s=>s.primary&&source.slice(s.startByte,s.endByte).includes(primary)),JSON.stringify(d));
   assert.equal(r.observation.artifactSha256,null);
  }else assert.match(r.observation.artifactSha256,/^[a-f0-9]{64}$/);
 }
 const changed=await observeClosedRustOwnership({...input,source:accepted.replace('7','9')});
 assert.equal(changed.status,'COMPILER_ACCEPTED');
 const replay=await observeClosedRustOwnership({...input,source:accepted});
 assert.equal(replay.status,'COMPILER_ACCEPTED');
 const original=await observeClosedRustOwnership({...input,source:accepted});
 assert.deepEqual(replay,original,'native metadata and configuration must reproduce across distinct private source directories');
 assert.notEqual(changed.scope.sourceSha256,replay.scope.sourceSha256);
 assert.equal((await observeClosedRustOwnership({...input,source:accepted,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
