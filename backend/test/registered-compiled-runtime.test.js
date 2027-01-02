import assert from 'node:assert/strict';
import test from 'node:test';
import {registerCompiledRuntime,observeRegisteredCompiledRuntime} from '../src/registered-compiled-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const base={language:'c',fixtureId:'add',revisionSha256,expectedToolchainSha256:wrong};
const enabled=process.env.TESTLAB_SYSTEMS_COMPILERS==='1';
test('fixed compiler runtime refuses arbitrary source/argv, unknown fixtures and cancelled requests',async()=>{
 for(const value of [{...base,source:'int main(){}'},{...base,args:['x']},{...base,fixtureId:'constructor'},{...base,language:'__proto__'},{...base,revisionSha256:1}]){
  const r=await observeRegisteredCompiledRuntime(value);assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeRegisteredCompiledRuntime({...base,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
async function qualify(language,binary){
 const enrollment=await registerCompiledRuntime({language,binary});
 const input={language,fixtureId:'add',revisionSha256,expectedToolchainSha256:enrollment.toolchainSha256,binary};
 const [a,b,zero,nonzero,negative,invalid]=await Promise.all([observeRegisteredCompiledRuntime(input),observeRegisteredCompiledRuntime(input),
  ...['zero-branch','nonzero-branch','wrong-oracle','invalid-source'].map(fixtureId=>observeRegisteredCompiledRuntime({...input,fixtureId}))]);
 for(const result of [a,b,zero,nonzero]){
  assert.equal(result.status,'FIXTURE_MATCHED',JSON.stringify(result));assert.equal(result.executed,true);assert.equal(result.executedCustomerSource,false);assert.equal(result.productionReady,false);
 }
 assert.equal(a.observed,10);assert.equal(zero.observed,1);assert.equal(nonzero.observed,0);
 assert.deepEqual(a.scope,b.scope);assert.equal(a.observed,b.observed);assert.equal(a.artifactSha256,b.artifactSha256);
 assert.equal(negative.status,'FIXTURE_MISMATCHED',JSON.stringify(negative));assert.equal(negative.observed,10);assert.equal(negative.expected,11);
 assert.equal(a.scope.inputsSha256,negative.scope.inputsSha256);assert.notEqual(a.scope.configurationSha256,negative.scope.configurationSha256);
 assert.equal(invalid.status,['java','shell'].includes(language)?'SOURCE_REJECTED':'COMPILER_REJECTED',JSON.stringify(invalid));
 assert.equal(invalid.executedCustomerSource,false);
 const mismatch=await observeRegisteredCompiledRuntime({...input,expectedToolchainSha256:wrong});assert.equal(mismatch.reason,'TOOLCHAIN_MISMATCH');assert.equal(mismatch.executed,false);
}
for(const language of ['c','cpp','assembly'])test('actual '+language+' compiled static scalar result and negative controls',{skip:!enabled&&process.env.TESTLAB_LOCAL_NATIVE!=='1'},()=>qualify(language));
test('actual Java source-launcher runtime and rejection',{skip:!enabled&&process.env.TESTLAB_JAVA_BINDINGS!=='1'},()=>qualify('java',process.env.TESTLAB_JAVA_BIN));
test('actual Rust compiler and scalar runtime',{skip:!enabled},()=>qualify('rust',process.env.TESTLAB_RUSTC));
test('actual registered POSIX shell scalar runtime',{skip:!enabled&&process.env.TESTLAB_LOCAL_NATIVE!=='1'},()=>qualify('shell'));
test('fixture trace adds native execution evidence while retaining prior type observations',()=>{
 for(const languageId of ['c','cpp','assembly','rust','java','shell']){
  const {languages}=languageRequirementTrace({languageId});
  for(const id of ['LANG-04','LANG-16','LANG-47']){
   const row=languages[0].requirements.find(r=>r.id===id);
   assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
   assert.ok(row.evidence.some(e=>e.profileId==='registered-compiled-runtime'&&e.qualification==='FIXTURE_QUALIFIED'));
  }
  assert.equal(languages[0].customerRunStatus,'NOT_EXECUTED');
 }
});
