import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerCSharpPrivacyToolchain,observeCSharpPrivacyFlow} from '../src/csharp-privacy-flow.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const worker=process.env.TESTLAB_DOTNET_BIN,hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const source='static class Fixture {static string Relay(string x){return x+"!";} static void Publish(string x){} static void Entry(string secret,string label){string local=Relay(secret);Publish(local);Publish(label);}}\n';
const policy={entryFunction:'Entry',sensitiveParameters:[0],sinks:[{function:'Publish',authorized:false}]};
const request=(source,tool,policyValue=policy)=>({path:'Fixture.cs',source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:tool.toolchainSha256,policy:policyValue});
test('actual native C# type-attributed string flow distinguishes declared sensitive, public and authorized sink arguments',{skip:!worker,timeout:60000},async()=>{
 const t=await registerCSharpPrivacyToolchain(),report=await observeCSharpPrivacyFlow(request(source,t));
 assert.equal(report.status,'LEAK_OBSERVED',JSON.stringify(report));assert.deepEqual(report.flows.map(f=>[f.origin,f.classification]),[['SENSITIVE','LEAK'],['PUBLIC','PUBLIC']]);
 assert.equal(report.executedCustomerSource,false);
 assert.equal(source.slice(report.flows[0].sinkDeclarationRange.startByte,report.flows[0].sinkDeclarationRange.endByte),'static void Publish(string x){}');
 assert.ok(report.flows[0].trail.some(r=>source.slice(r.startByte,r.endByte)==='string secret' || source.slice(r.startByte,r.endByte)==='secret'));
 const allowed=await observeCSharpPrivacyFlow(request(source,t,{...policy,sinks:[{function:'Publish',authorized:true}]}));
 assert.equal(allowed.status,'SCOPED_FLOW_RECORDED',JSON.stringify(allowed));assert.deepEqual(allowed.flows.map(f=>f.classification),['AUTHORIZED','PUBLIC']);
 for(const bad of [source.replace('string local=Relay(secret)','string local=Relay(secret);local = label'),source.replace('Publish(local);Publish(label);','if(local==label){Publish(local);}'),source.replace('return x+"!"','return Relay(x)'),source.replace('Publish(local)','System.Threading.Tasks.Task.Run(()=>Publish(local))'),source.replace('Publish(local)','unknown(local)')]){
  const r=await observeCSharpPrivacyFlow(request(bad,t));assert.ok(['BLOCKED','TYPE_ERRORS'].includes(r.status),JSON.stringify(r));assert.deepEqual(r.flows,[]);
 }
 assert.equal((await observeCSharpPrivacyFlow({...request(source,t),expectedToolchainSha256:'b'.repeat(64)})).reason,'CSHARP_FLOW_TOOLCHAIN_MISMATCH');
});
test('signed C# native privacy review preserves a leak as a finding and does not promote it to passing evidence',{skip:!worker,timeout:60000},async()=>{
 const t=await registerCSharpPrivacyToolchain(),adapter=sampleAssuranceAdapter('csharp-native-privacy-flow',{binary:t.base.native.binary.path,expectedToolchainSha256:t.toolchainSha256,policy}),sample={path:'Fixture.cs',revisionSha256,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'LEAK_OBSERVED',JSON.stringify(report));assert.deepEqual(adapter.canonicalize(report,bound),report);assert.ok(!adapter.passingStatuses.includes(report.status));
 const bad=structuredClone(report);bad.flows[0].classification='PUBLIC';assert.equal(adapter.canonicalize(bad,bound),null);
 const workerKey=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:workerKey.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:workerKey.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:workerKey.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});

test('C# privacy flow evidence only advances its actual native scope',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='registered-csharp-native-privacy-flow');
  assert.equal(Boolean(p),l.id==='csharp'&&['LANG-13','LANG-46'].includes(row.id));if(p)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
