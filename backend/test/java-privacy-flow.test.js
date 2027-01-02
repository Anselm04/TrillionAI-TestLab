import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerJavaPrivacyToolchain,observeJavaPrivacyFlow} from '../src/java-privacy-flow.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const worker=process.env.TESTLAB_JAVA_BIN,hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const source='class Fixture {static String relay(String x){return x+"!";} static void publish(String x){} static void entry(String secret,String label){String local=relay(secret);publish(local);publish(label);}}\n';
const policy={entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'publish',authorized:false}]};
const request=(source,tool,policyValue=policy)=>({path:'Fixture.java',source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:tool.toolchainSha256,policy:policyValue});
test('actual native Java type-attributed string flow distinguishes declared sensitive, public and authorized sink arguments',{skip:!worker,timeout:60000},async()=>{
 const t=await registerJavaPrivacyToolchain(),report=await observeJavaPrivacyFlow(request(source,t));
 assert.equal(report.status,'LEAK_OBSERVED',JSON.stringify(report));assert.deepEqual(report.flows.map(f=>[f.origin,f.classification]),[['SENSITIVE','LEAK'],['PUBLIC','PUBLIC']]);
 assert.equal(report.executedCustomerSource,false);
 assert.equal(source.slice(report.flows[0].sinkDeclarationRange.startByte,report.flows[0].sinkDeclarationRange.endByte),'static void publish(String x){}');
 assert.ok(report.flows[0].trail.some(r=>source.slice(r.startByte,r.endByte)==='String secret' || source.slice(r.startByte,r.endByte)==='secret'));
 const allowed=await observeJavaPrivacyFlow(request(source,t,{...policy,sinks:[{function:'publish',authorized:true}]}));
 assert.equal(allowed.status,'SCOPED_FLOW_RECORDED',JSON.stringify(allowed));assert.deepEqual(allowed.flows.map(f=>f.classification),['AUTHORIZED','PUBLIC']);
 for(const bad of [source.replace('String local=relay(secret)','String local=relay(secret);local = label'),source.replace('publish(local);publish(label);','if(local.equals(label)){publish(local);}'),source.replace('return x+"!"','return relay(x)'),source.replace('publish(local)','new Thread(()->publish(local)).start()'),source.replace('publish(local)','unknown(local)')]){
  const r=await observeJavaPrivacyFlow(request(bad,t));assert.ok(['BLOCKED','TYPE_ERRORS'].includes(r.status),JSON.stringify(r));assert.deepEqual(r.flows,[]);
 }
 assert.equal((await observeJavaPrivacyFlow({...request(source,t),expectedToolchainSha256:'b'.repeat(64)})).reason,'JAVA_FLOW_TOOLCHAIN_MISMATCH');
});
test('signed Java native privacy review preserves a leak as a finding and does not promote it to passing evidence',{skip:!worker,timeout:60000},async()=>{
 const t=await registerJavaPrivacyToolchain(),adapter=sampleAssuranceAdapter('java-native-privacy-flow',{binary:t.native.components.launcher.path,expectedToolchainSha256:t.toolchainSha256,policy}),sample={path:'Fixture.java',revisionSha256,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'LEAK_OBSERVED',JSON.stringify(report));assert.deepEqual(adapter.canonicalize(report,bound),report);assert.ok(!adapter.passingStatuses.includes(report.status));
 const bad=structuredClone(report);bad.flows[0].classification='PUBLIC';assert.equal(adapter.canonicalize(bad,bound),null);
 const workerKey=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:workerKey.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:workerKey.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:workerKey.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});

test('Java privacy flow evidence only advances its actual native scope',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='registered-java-native-privacy-flow');
  assert.equal(Boolean(p),l.id==='java'&&['LANG-13','LANG-46'].includes(row.id));if(p)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
