import assert from 'node:assert/strict';
import test from 'node:test';
import {parseRegisteredRustMir,observeRegisteredRustMir} from '../src/rust-mir-type-observation.js';
import {registerCompiledRuntime} from '../src/registered-compiled-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const sample=`fn probe(_1: i32, _2: i32) -> i32 {
    debug a => _1;
    let mut _0: i32;
    bb0: { _0 = Add(copy _1, copy _2); return; }
}
fn caller(_1: i32) -> i32 {
    let mut _0: i32;
    bb0: {
        _0 = probe(copy _1, const 3_i32) -> [return: bb1, unwind continue];
    }
    bb1: { return; }
}
`;
test('bounded MIR parser requires both typed declarations and a real direct call terminator',()=>{
 const r=parseRegisteredRustMir(sample);
 assert.deepEqual(r,{probe:{parameters:['i32','i32'],result:'i32'},caller:{parameters:['i32'],result:'i32'},calls:[{caller:'caller',callee:'probe',argumentTypes:['i32','i32'],resultType:'i32'}]});
 for(const bad of [sample.replace('const 3_i32','const 3_i64'),sample.replace('probe(copy _1','probe(copy _99'),sample.replace('-> [return: bb1, unwind continue]',';'),sample+'\nfn probe(_1: i32, _2: i32) -> i32 {\n}\n',sample.replace('let mut _0: i32;','let mut _0: i64;')])assert.throws(()=>parseRegisteredRustMir(bad));
});
test('registered Rust MIR adapter refuses arbitrary source and cancellation',async()=>{
 const input={fixtureId:'i32',revisionSha256,expectedToolchainSha256:wrong};
 for(const extra of [{source:'untrusted'},{args:['--emit=asm']},{fixtureId:'unknown'},{revisionSha256:null}]){
  const r=await observeRegisteredRustMir({...input,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeRegisteredRustMir({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
test('actual Rust compiler MIR observes changed signatures and compiler-confirmed rejection',{skip:process.env.TESTLAB_SYSTEMS_COMPILERS!=='1',timeout:300000},async()=>{
 const binary=process.env.TESTLAB_RUSTC,pin=await registerCompiledRuntime({language:'rust',binary});
 const input={fixtureId:'i32',revisionSha256,expectedToolchainSha256:pin.toolchainSha256,binary};
 const a=await observeRegisteredRustMir(input),b=await observeRegisteredRustMir(input);
 const alt=await observeRegisteredRustMir({...input,fixtureId:'i64'}),bad=await observeRegisteredRustMir({...input,fixtureId:'type-error'});
 for(const r of [a,b,alt]){assert.equal(r.status,'TYPES_OBSERVED',JSON.stringify(r));assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);}
 assert.deepEqual(a.observation.probe,{parameters:['i32','i32'],result:'i32'});
 assert.deepEqual(alt.observation.probe,{parameters:['i64','i64'],result:'i64'});
 assert.equal(a.observation.calls[0].callee,'probe');assert.equal(alt.observation.calls[0].resultType,'i64');
 assert.deepEqual(a.scope,b.scope);assert.deepEqual(a.observation,b.observation);
 assert.equal(bad.status,'COMPILER_TYPE_REJECTED',JSON.stringify(bad));assert.equal(bad.diagnosticCode,'E0308');
 assert.equal((await observeRegisteredRustMir({...input,expectedToolchainSha256:wrong})).reason,'TOOLCHAIN_MISMATCH');
});
test('Rust type and call evidence is partial and does not claim customer execution',()=>{
 const [l]=languageRequirementTrace({languageId:'rust'}).languages;
 for(const id of ['LANG-05','LANG-06']){
  const r=l.requirements.find(row=>row.id===id);assert.equal(r.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(r.evidence.find(e=>e.profileId==='rust-registered-mir-types').qualification,'FIXTURE_QUALIFIED');
 }
 assert.equal(l.customerRunStatus,'NOT_EXECUTED');
});
