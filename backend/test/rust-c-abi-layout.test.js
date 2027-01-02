import assert from 'node:assert/strict';
import test from 'node:test';
import {observeRegisteredRustCAbi,registerRustCAbiToolchain,decodeRustCLayoutObject} from '../src/rust-c-abi-layout.js';

const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const expectedLayout={size:12,alignment:4,fields:[
 {name:'tag',offset:0,size:1},{name:'count',offset:4,size:4},{name:'delta',offset:8,size:2}
]};
test('fixed Rust C ABI admission refuses caller-supplied executable, source, arguments and cancelled jobs',async()=>{
 for(const extra of [{fixtureId:'unregistered'},{source:'int main(){}'},{binary:'/tmp/rustc'},{args:['-o','danger']},{revisionSha256:null}]){
  const r=await observeRegisteredRustCAbi({fixtureId:'compatible',revisionSha256,expectedToolchainSha256:wrong,...extra});
  assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);
 }
 assert.equal((await observeRegisteredRustCAbi({fixtureId:'compatible',revisionSha256,expectedToolchainSha256:wrong,signal:AbortSignal.abort()})).reason,'CANCELLED');
 assert.throws(()=>decodeRustCLayoutObject(Buffer.alloc(64)));
});
test('actual GCC and rustc produce matching layout and run fixed bidirectional struct call; same-size offset and field-width drift link but never execute',{skip:process.env.TESTLAB_SYSTEMS_COMPILERS!=='1',timeout:300000},async()=>{
 const tool=await registerRustCAbiToolchain(),input={revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const invoke=fixtureId=>observeRegisteredRustCAbi({...input,fixtureId});
 const a=await invoke('compatible'),b=await invoke('compatible');
 for(const r of [a,b]){
  assert.equal(r.status,'ABI_FIXTURE_MATCHED',JSON.stringify(r));assert.deepEqual(r.layouts,{c:expectedLayout,rust:expectedLayout});
  assert.equal(r.linked,true);assert.equal(r.executed,true);assert.equal(r.executedCustomerSource,false);
  assert.equal(r.observed,42);assert.match(r.artifactSha256,/^[a-f0-9]{64}$/);
 }
 assert.deepEqual(a.scope,b.scope);assert.equal(a.artifactSha256,b.artifactSha256);
 const order=await invoke('field-order-drift'),width=await invoke('field-width-drift');
 for(const r of [order,width]){
  assert.equal(r.status,'LAYOUT_MISMATCH',JSON.stringify(r));assert.equal(r.linked,true);
  assert.equal(r.executed,false);assert.equal(r.executionAttempted,false);assert.equal(r.layouts.rust.size,r.layouts.c.size);
  assert.equal(r.layouts.rust.alignment,r.layouts.c.alignment);assert.equal(r.layoutMatch,false);
 }
 assert.equal(order.layouts.rust.fields[0].offset,8);assert.equal(order.layouts.rust.fields[2].offset,0);
 assert.equal(width.layouts.rust.fields[0].size,2);
 assert.deepEqual(width.layouts.rust.fields.map(f=>f.offset),width.layouts.c.fields.map(f=>f.offset));
 const missing=await invoke('missing-export');assert.equal(missing.status,'SYMBOL_LINK_REJECTED',JSON.stringify(missing));
 assert.equal(missing.layoutMatch,true);assert.equal(missing.linked,false);assert.equal(missing.executionAttempted,false);
 const failed=await invoke('wrong-runtime-oracle');assert.equal(failed.status,'ABI_FIXTURE_MISMATCHED',JSON.stringify(failed));
 assert.equal(failed.expected,43);assert.equal(failed.observed,42);assert.equal(failed.artifactSha256,a.artifactSha256);
 assert.equal((await observeRegisteredRustCAbi({...input,fixtureId:'compatible',expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
