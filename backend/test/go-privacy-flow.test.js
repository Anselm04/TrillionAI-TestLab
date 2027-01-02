import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerGoPrivacyToolchain,observeGoPrivacyFlow} from '../src/go-privacy-flow.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const worker=process.env.TESTLAB_GO_PRIVACY_WORKER,hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const source='package fixture\nfunc relay(x string) string {return x + "!"}\nfunc publish(x string) {}\nfunc entry(secret,label string) {local := relay(secret);publish(local);publish(label)}\n';
const policy={entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'publish',authorized:false}]};
const request=(source,tool,policyValue=policy)=>({path:'fixture.go',source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:tool.toolchainSha256,policy:policyValue});
test('actual native Go type-attributed string flow distinguishes declared sensitive, public and authorized sink arguments',{skip:!worker,timeout:60000},async()=>{
 const t=await registerGoPrivacyToolchain(),report=await observeGoPrivacyFlow(request(source,t));
 assert.equal(report.status,'LEAK_OBSERVED',JSON.stringify(report));assert.deepEqual(report.flows.map(f=>[f.origin,f.classification]),[['SENSITIVE','LEAK'],['PUBLIC','PUBLIC']]);
 assert.equal(report.executedCustomerSource,false);
 assert.equal(source.slice(report.flows[0].sinkDeclarationRange.startByte,report.flows[0].sinkDeclarationRange.endByte),'publish');
 assert.ok(report.flows[0].trail.some(r=>source.slice(r.startByte,r.endByte)==='secret'));
 const allowed=await observeGoPrivacyFlow(request(source,t,{...policy,sinks:[{function:'publish',authorized:true}]}));
 assert.equal(allowed.status,'SCOPED_FLOW_RECORDED',JSON.stringify(allowed));assert.deepEqual(allowed.flows.map(f=>f.classification),['AUTHORIZED','PUBLIC']);
 for(const bad of [source.replace('local := relay(secret)','local := relay(secret);local = label'),source.replace('publish(local);publish(label)','if local == label {publish(local)}'),source.replace('return x + "!"','return relay(x)'),source.replace('publish(local)','go publish(local)'),source.replace('publish(local)','unknown(local)')]){
  const r=await observeGoPrivacyFlow(request(bad,t));assert.ok(['BLOCKED','TYPE_ERRORS'].includes(r.status),JSON.stringify(r));assert.deepEqual(r.flows,[]);
 }
 assert.equal((await observeGoPrivacyFlow({...request(source,t),expectedToolchainSha256:'b'.repeat(64)})).reason,'GO_FLOW_TOOLCHAIN_MISMATCH');
});
test('signed Go native privacy review preserves a leak as a finding and does not promote it to passing evidence',{skip:!worker,timeout:60000},async()=>{
 const t=await registerGoPrivacyToolchain(),adapter=sampleAssuranceAdapter('go-native-privacy-flow',{binary:t.native.worker.path,expectedToolchainSha256:t.toolchainSha256,policy}),sample={path:'fixture.go',revisionSha256,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'LEAK_OBSERVED',JSON.stringify(report));assert.deepEqual(adapter.canonicalize(report,bound),report);assert.ok(!adapter.passingStatuses.includes(report.status));
 const bad=structuredClone(report);bad.flows[0].classification='PUBLIC';assert.equal(adapter.canonicalize(bad,bound),null);
 const workerKey=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:workerKey.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:workerKey.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:workerKey.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});

test('Go privacy flow evidence only advances its actual native scope',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='registered-go-native-privacy-flow');
  assert.equal(Boolean(p),l.id==='go'&&['LANG-13','LANG-46'].includes(row.id));if(p)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
