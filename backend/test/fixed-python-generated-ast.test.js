import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {FIXED_PYTHON_GENERATED_SOURCE,registerFixedPythonGeneratedToolchain,observeFixedPythonGenerated,validFixedPythonGeneratedProjection} from '../src/fixed-python-generated-ast.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_PYTHON_SCALAR_BIN,rev='a'.repeat(64);
test('actual pinned CPython generated AST maps native compiler positions and detects shifted origin',{skip:!binary,timeout:60000},async()=>{
 const t=await registerFixedPythonGeneratedToolchain({pythonPath:binary}),r=await observeFixedPythonGenerated({revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{pythonPath:binary});
 assert.equal(r.status,'PYTHON_GENERATED_ORIGIN_MATCHED',JSON.stringify(r));
 assert.deepEqual(r.projection.originalSpan,[2,2,16,17]);assert.deepEqual(r.projection.nativeCallSpan,r.projection.originalSpan);
 assert.deepEqual(r.projection.emittedCallSpan,[2,2,16,32]);assert.deepEqual(r.projection.mutationSpan,[2,2,17,18]);assert.equal(r.projection.syntheticHelperLine,101);
 assert.equal(validFixedPythonGeneratedProjection({...r.projection,nativeCallSpan:r.projection.mutationSpan}),false);
 assert.equal((await observeFixedPythonGenerated({revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{pythonPath:binary})).status,'BLOCKED');
 assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);
});
test('independent signed Python generated origin replay binds exact fixture and projection',{skip:!binary,timeout:120000},async()=>{
 const t=await registerFixedPythonGeneratedToolchain({pythonPath:binary}),adapter=sampleAssuranceAdapter('fixed-python-generated-ast',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'fixture.py',source:Buffer.from(FIXED_PYTHON_GENERATED_SOURCE),revisionSha256:rev},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'PYTHON_GENERATED_ORIGIN_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('unknown generator')}));
 assert.equal(adapter.canonicalize({...report,projection:{...report.projection,syntheticHelperLine:2}},bound),null);assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('generated origin evidence advances only Python LANG-23',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-python-generated-ast');assert.equal(Boolean(e),l.id==='python'&&row.id==='LANG-23');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
