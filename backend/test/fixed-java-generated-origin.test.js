import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {FIXED_JAVA_GENERATED_SOURCE,registerFixedJavaGeneratedToolchain,observeFixedJavaGenerated,validFixedJavaGeneratedProjection} from '../src/fixed-java-generated-origin.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_JAVA_BIN,revisionSha256='a'.repeat(64);
test('actual javac generated source binding and bytecode invocation reproduce exact native artifacts',{skip:!binary,timeout:180000},async()=>{
 const t=await registerFixedJavaGeneratedToolchain({javaPath:binary}),req={revisionSha256,expectedToolchainSha256:t.toolchainSha256},r=await observeFixedJavaGenerated(req,{javaPath:binary});
 assert.equal(r.status,'JAVA_GENERATED_ORIGIN_MATCHED',JSON.stringify(r));assert.equal(r.projection.nativeType,'long');assert.equal(r.projection.helperBinding,'generatedOffset');
 assert.equal(FIXED_JAVA_GENERATED_SOURCE.slice(...r.projection.originalSpan),'2L');assert.equal(validFixedJavaGeneratedProjection({...r.projection,originalSpan:r.projection.mutationSpan}),false);
 assert.match(r.artifactSha256,/^[a-f0-9]{64}$/);assert.match(r.disassemblySha256,/^[a-f0-9]{64}$/);assert.equal(r.executedCustomerSource,false);assert.equal(r.executed,false);
 assert.equal((await observeFixedJavaGenerated({...req,expectedToolchainSha256:'b'.repeat(64)},{javaPath:binary})).status,'BLOCKED');
});
test('independent signed generated Java origin review binds exact source and native classfile',{skip:!binary,timeout:180000},async()=>{
 const t=await registerFixedJavaGeneratedToolchain({javaPath:binary}),adapter=sampleAssuranceAdapter('fixed-java-generated-origin',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'Fixture.java',source:Buffer.from(FIXED_JAVA_GENERATED_SOURCE),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'JAVA_GENERATED_ORIGIN_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('class Unknown{}')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('fixed generated Java origin remains scoped to LANG-23',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-java-generated-origin');assert.equal(Boolean(e),l.id==='java'&&row.id==='LANG-23');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
