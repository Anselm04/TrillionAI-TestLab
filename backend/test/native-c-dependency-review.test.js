import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerNativeCDependencyToolchain,observeNativeCDependencies,compareNativeCDependencyImpact} from '../src/native-c-dependency-review.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_OBJC_CLANG_BIN,libraryPath=process.env.TESTLAB_OBJC_CLANG_LIBRARY,hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const mk=(path,source)=>({path,source,sourceSha256:hash(source)});
const fixture=language=>[mk('src/main.'+language,'#include "middle.h"\nlong long main_value() {return leaf();}\n'),mk('src/middle.h','#include "nested/leaf.h"\n'),mk('src/nested/leaf.h','long long leaf();\n'),mk('src/other.'+language,'long long other() {return 2;}\n')];
for(const language of ['c','cpp']){
 const req=(files,t,rev=revisionSha256)=>({files,revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256});
 test('native '+language+' include closure and invalidation track changed and removed headers',{skip:!binary,timeout:180000},async()=>{
  const t=await registerNativeCDependencyToolchain(language,{compilerPath:binary,libraryPath}),files=fixture(language),opts={compilerPath:binary,libraryPath};
  const r=await observeNativeCDependencies(language,req(files,t),opts);
  assert.equal(r.status,'NATIVE_INCLUDE_CLOSURE_RECORDED',JSON.stringify(r));assert.deepEqual(r.graph.edges,[{from:'src/main.'+language,to:'src/middle.h'},{from:'src/middle.h',to:'src/nested/leaf.h'}]);assert.equal(r.cacheReuseAuthorized,false);
  const changed=files.map(f=>f.path.endsWith('leaf.h')?mk(f.path,'long long leaf(long long v);\n'):f);
  const comparison=await compareNativeCDependencyImpact(language,req(files,t),req(changed,t,'b'.repeat(64)),opts);
  assert.equal(comparison.status,'NATIVE_DECLARED_IMPACT_RECORDED',JSON.stringify(comparison));assert.deepEqual(comparison.recheck,['src/main.'+language,'src/middle.h','src/nested/leaf.h']);assert.equal(comparison.cacheReuseAuthorized,false);
  const removed=files.filter(f=>!f.path.endsWith('leaf.h')).map(f=>f.path.endsWith('middle.h')?mk(f.path,'long long leaf();\n'):f);
  const drop=await compareNativeCDependencyImpact(language,req(files,t),req(removed,t,'c'.repeat(64)),opts);
  assert.deepEqual(drop.removed,['src/nested/leaf.h']);assert.deepEqual(drop.recheck,['src/main.'+language,'src/middle.h']);
  for(const bad of [
   files.map((f,i)=>i===0?mk(f.path,'#include <stdio.h>\n'):f),
   files.map((f,i)=>i===0?mk(f.path,'#include "../other.h"\n'):f),
   files.map((f,i)=>i===0?mk(f.path,'#define X "middle.h"\n#include X\n'):f),
   files.map((f,i)=>i===0?mk(f.path,'#include "missing.h"\n'):f),
   files.map((f,i)=>i===2?mk(f.path,'#include "leaf.h"\n'):f),
   files.map((f,i)=>i===0?mk(f.path,'#if 0\n#include "middle.h"\n#endif\n'):f),
   files.map((f,i)=>i===0?{...f,sourceSha256:'0'.repeat(64)}:f)
  ])assert.equal((await observeNativeCDependencies(language,req(bad,t),opts)).status,'BLOCKED');
 });
 test('signed '+language+' native include manifest review reproduces exact closure without cache authority',{skip:!binary,timeout:180000},async()=>{
  const t=await registerNativeCDependencyToolchain(language,{compilerPath:binary,libraryPath}),adapter=sampleAssuranceAdapter(language+'-native-include-closure',{binary,...(libraryPath?{libraryPath}:{}),expectedToolchainSha256:t.toolchainSha256}),sample={path:'manifest.json',source:Buffer.from(JSON.stringify({files:fixture(language)})),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'NATIVE_INCLUDE_CLOSURE_RECORDED');assert.equal(report.cacheReuseAuthorized,false);assert.equal(adapter.canonicalize({...report,cacheReuseAuthorized:true},bound),null);assert.equal(adapter.canonicalize({...report,manifestSha256:'0'.repeat(64)},bound),null);
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });
}
test('submitted native include evidence is restricted to C/C++ LANG-22',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='submitted-native-c-include-closure');assert.equal(Boolean(e),['c','cpp'].includes(l.id)&&row.id==='LANG-22');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
