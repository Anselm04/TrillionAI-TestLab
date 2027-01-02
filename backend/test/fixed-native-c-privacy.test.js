import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {FIXED_NATIVE_C_PRIVACY_SOURCE,registerFixedNativeCPrivacyToolchain,observeFixedNativeCPrivacy} from '../src/fixed-native-c-privacy.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_OBJC_CLANG_BIN,libraryPath=process.env.TESTLAB_OBJC_CLANG_LIBRARY,rev='a'.repeat(64);
for(const language of ['c','cpp']){
 test('actual native '+language+' privacy classification follows compiler identities and source mutation',{skip:!binary,timeout:120000},async()=>{
  const t=await registerFixedNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath}),r=await observeFixedNativeCPrivacy(language,{revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{compilerPath:binary,libraryPath});
  assert.equal(r.status,'FIXED_C_PRIVACY_MATCHED',JSON.stringify(r));assert.deepEqual(r.flows.map(x=>[x.sink,x.classification]),[['public_sink','LEAK'],['private_sink','AUTHORIZED'],['public_sink','PUBLIC']]);
  assert.deepEqual(r.mutationFlows.map(x=>x.classification),['PUBLIC','PUBLIC','PUBLIC']);
  const data=Buffer.from(FIXED_NATIVE_C_PRIVACY_SOURCE);assert.equal(data.subarray(r.flows[0].argumentRange.startByte,r.flows[0].argumentRange.endByte).toString(),'alias');
  assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);
  assert.equal((await observeFixedNativeCPrivacy(language,{revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{compilerPath:binary,libraryPath})).status,'BLOCKED');
 });
 test('signed independent '+language+' native privacy controls bind exact synthetic fixture',{skip:!binary,timeout:180000},async()=>{
  const t=await registerFixedNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath}),adapter=sampleAssuranceAdapter('fixed-'+language+'-privacy',{binary,...(libraryPath?{libraryPath}:{}),expectedToolchainSha256:t.toolchainSha256}),sample={path:'fixture.'+language,source:Buffer.from(FIXED_NATIVE_C_PRIVACY_SOURCE),revisionSha256:rev},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'FIXED_C_PRIVACY_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('unknown')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });
}
test('native privacy fixed fixture advances only C/C++ LANG-46',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-fixed-native-c-privacy');assert.equal(Boolean(e),['c','cpp'].includes(l.id)&&row.id==='LANG-46');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
