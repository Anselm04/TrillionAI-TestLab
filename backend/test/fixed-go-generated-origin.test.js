import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {FIXED_GO_GENERATED_SOURCE,registerFixedGoGeneratedToolchain,observeFixedGoGenerated,validFixedGoGeneratedProjection} from '../src/fixed-go-generated-origin.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_GO_DEPENDENCY_BIN,revisionSha256='a'.repeat(64);
test('actual Go generated source origin and type binding reproduce exact native object artifacts',{skip:!binary,timeout:300000},async()=>{
 const t=await registerFixedGoGeneratedToolchain({goPath:binary}),req={revisionSha256,expectedToolchainSha256:t.toolchainSha256},r=await observeFixedGoGenerated(req,{goPath:binary});
 assert.equal(r.status,'GO_GENERATED_ORIGIN_MATCHED',JSON.stringify(r));assert.equal(r.projection.nativeType,'int64');assert.equal(r.projection.helperBinding,'generatedOffset');
 assert.equal(FIXED_GO_GENERATED_SOURCE.slice(r.projection.originalSpan.startByte,r.projection.originalSpan.endByte),'2');assert.notDeepEqual(r.projection.mutationSpan,r.projection.originalSpan);assert.equal(validFixedGoGeneratedProjection({...r.projection,originalSpan:r.projection.mutationSpan}),false);
 assert.match(r.generatedArtifactSha256,/^[a-f0-9]{64}$/);assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);
 assert.equal((await observeFixedGoGenerated({...req,expectedToolchainSha256:'b'.repeat(64)},{goPath:binary})).status,'BLOCKED');
});
test('independent signed Go generated source review binds original source and native object',{skip:!binary,timeout:450000},async()=>{
 const t=await registerFixedGoGeneratedToolchain({goPath:binary}),adapter=sampleAssuranceAdapter('fixed-go-generated-origin',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'fixture.go',source:Buffer.from(FIXED_GO_GENERATED_SOURCE),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'GO_GENERATED_ORIGIN_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('package unknown')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('fixed Go generated origin evidence only contributes LANG-23',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-go-generated-origin');assert.equal(Boolean(e),l.id==='go'&&row.id==='LANG-23');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
