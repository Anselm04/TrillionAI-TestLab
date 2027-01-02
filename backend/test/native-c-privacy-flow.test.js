import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerNativeCPrivacyToolchain,observeNativeCPrivacyFlow} from '../src/native-c-privacy-flow.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_OBJC_CLANG_BIN,libraryPath=process.env.TESTLAB_OBJC_CLANG_LIBRARY,hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const source=`long long combine(long long a, long long b) { long long t = a + b; return t * 2; }
long long relay(long long value, long long fixed) { return combine(value, fixed); }
void publish(long long value, long long label) {}
void internal(long long value) {}
void entry(long long secret, long long public_value) {
    long long alias = relay(secret, public_value);
    publish(alias, public_value);
    internal(alias);
    publish(public_value, 7);
}
`;
const policy={entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'publish',authorized:false},{function:'internal',authorized:true}]};
for(const language of ['c','cpp']){
 const req=(source,t,p=policy)=>({source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:t.toolchainSha256,path:'src/fixture.'+language,policy:p});
 test('actual '+language+' submitted scalar flow observes multi-argument sensitive and public sinks',{skip:!binary,timeout:180000},async()=>{
  const t=await registerNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath}),result=await observeNativeCPrivacyFlow(language,req(source,t),{compilerPath:binary,libraryPath});
  assert.equal(result.status,'LEAK_OBSERVED',JSON.stringify(result));assert.deepEqual(result.flows.map(f=>[f.sink,f.argumentIndex,f.classification]),[['publish',0,'LEAK'],['publish',1,'PUBLIC'],['internal',0,'AUTHORIZED'],['publish',0,'PUBLIC'],['publish',1,'PUBLIC']]);
  assert.ok(result.flows[0].trail.some(r=>source.slice(r.startByte,r.endByte)==='secret'));assert.equal(result.executedCustomerSource,false);
  const allowed=await observeNativeCPrivacyFlow(language,req(source,t,{...policy,sinks:policy.sinks.map(s=>({...s,authorized:true}))}),{compilerPath:binary,libraryPath});assert.equal(allowed.status,'SCOPED_FLOW_RECORDED');
  for(const bad of [source.replace('publish(alias, public_value);','alias = public_value; publish(alias, public_value);'),source.replace('internal(alias);','if (alias) { internal(alias); }'),source.replace('return combine(value, fixed);','return relay(value, fixed);'),source.replace('publish(alias, public_value);','unknown(alias, public_value);'),source.replace('long long t = a + b;','long long *t = &a;'),source+'\nlong long unused(long long x) { return x; }\n','#include <stdio.h>\n'+source]){
   const r=await observeNativeCPrivacyFlow(language,req(bad,t),{compilerPath:binary,libraryPath});assert.equal(r.status,'BLOCKED',JSON.stringify(r));assert.deepEqual(r.flows,[]);
  }
  assert.equal((await observeNativeCPrivacyFlow(language,{...req(source,t),expectedToolchainSha256:'b'.repeat(64)},{compilerPath:binary,libraryPath})).reason,'TOOLCHAIN_MISMATCH');
 });
 test('independent signed '+language+' submitted privacy replay retains leak finding without passing it',{skip:!binary,timeout:180000},async()=>{
  const t=await registerNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath}),adapter=sampleAssuranceAdapter(language+'-native-privacy-flow',{binary,...(libraryPath?{libraryPath}:{}),expectedToolchainSha256:t.toolchainSha256,policy}),sample={path:'src/fixture.'+language,source:Buffer.from(source),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'LEAK_OBSERVED');assert.ok(!adapter.passingStatuses.includes(report.status));const altered=structuredClone(report);altered.flows[0].classification='PUBLIC';assert.equal(adapter.canonicalize(altered,bound),null);
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });
 test('submitted '+language+' authorized policy replay is scoped and rejects a foreign policy',{skip:!binary,timeout:180000},async()=>{
  const t=await registerNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath}),allowed={...policy,sinks:policy.sinks.map(x=>({...x,authorized:true}))};
  const make=policy=>sampleAssuranceAdapter(language+'-native-privacy-flow',{binary,...(libraryPath?{libraryPath}:{}),expectedToolchainSha256:t.toolchainSha256,policy});
  const adapter=make(allowed),sample={path:'src/fixture.'+language,source:Buffer.from(source),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'SCOPED_FLOW_RECORDED');assert.ok(adapter.passingStatuses.includes(report.status));assert.equal(make(policy).canonicalize(report,bound),null);
  const w=generateKeyPairSync('ed25519'),r=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:w.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:w.publicKey,reviewerPrivateKey:r.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:w.publicKey,reviewerPublicKey:r.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });

}
test('submitted native C privacy evidence remains scoped to C/C++ LANG-46',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='submitted-native-c-privacy-flow');assert.equal(Boolean(e),['c','cpp'].includes(l.id)&&row.id==='LANG-46');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
