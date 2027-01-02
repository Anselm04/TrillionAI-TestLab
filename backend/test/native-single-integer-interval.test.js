import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerNativeSingleIntegerToolchain,analyzeNativeSingleIntegerIntervals,verifyNativeSingleIntegerInterval} from '../src/native-single-integer-interval.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const profiles={
 zig:{enabled:process.env.TESTLAB_ZIG_BIN,path:'fixture.zig',source:(op,c)=>'export fn f(x: i64) i64 {\n    return x '+op+' '+c+';\n}\n',binary:t=>t.native.tool.path},
 fortran:{enabled:process.env.TESTLAB_FORTRAN_BIN,path:'fixture.f90',source:(op,c)=>'module fixture\nimplicit none\ncontains\ninteger(kind=8) function f(x) result(y)\ninteger(kind=8), intent(in) :: x\ny = x '+op+' '+c+'_8\nend function f\nend module fixture\n',binary:t=>t.native.driver.path}
};
for(const [language,p] of Object.entries(profiles)){
 test('actual '+language+' signed i64 code confirms a closed source operation and mathematical range',{skip:!p.enabled,timeout:120000},async()=>{
  const t=await registerNativeSingleIntegerToolchain({language}),request=(source,inputs={x:{min:0,max:4}})=>({language,path:p.path,source,sourceSha256:hash(source),revisionSha256,inputs,expectedToolchainSha256:t.toolchainSha256});
  for(const [op,c,range] of [['+',2,{min:2,max:6}],['-',2,{min:-2,max:2}],['*',3,{min:0,max:12}],['*',2,{min:0,max:8}]]){
   const source=p.source(op,c),r=await analyzeNativeSingleIntegerIntervals(request(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,range);assert.equal(r.executedCustomerSource,false);assert.ok(source.slice(r.trace.at(-1).sourceStatementRange.startByte,r.trace.at(-1).sourceStatementRange.endByte).includes('x '+op+' '+c));
  }
  assert.equal((await analyzeNativeSingleIntegerIntervals(request(p.source('/',2)))).reason,'OUTSIDE_CLOSED_'+language.toUpperCase()+'_I64_GRAMMAR');
  assert.notEqual((await analyzeNativeSingleIntegerIntervals(request(p.source('+',2),{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
  assert.equal((await analyzeNativeSingleIntegerIntervals({...request(p.source('+',2)),expectedToolchainSha256:'0'.repeat(64)})).reason,language.toUpperCase()+'_INTERVAL_TOOLCHAIN_MISMATCH');
  if(solver.library){const r=await verifyNativeSingleIntegerInterval(request(p.source('+',2)),solver);assert.equal(r.status,'CLOSED_'+language.toUpperCase()+'_INTERVAL_MODEL_VERIFIED',JSON.stringify(r));assert.equal(r.sourceProved,false);assert.equal((await verifyNativeSingleIntegerInterval(request(p.source('+',2)),solver,{claimedInterval:{min:2,max:5}})).status,'INCONCLUSIVE');}
 });
 test('signed '+language+' sample and declared pipeline reject altered source and tool identity',{skip:!p.enabled,timeout:120000},async()=>{
  const t=await registerNativeSingleIntegerToolchain({language}),source=p.source('+',2),options={inputs:{x:{min:0,max:4}},expectedToolchainSha256:t.toolchainSha256,binary:p.binary(t),expectedInterval:{min:2,max:6}},adapter=sampleAssuranceAdapter(language+'-closed-integer-interval',options),sample={path:p.path,revisionSha256,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
  if(solver.library){
   const js='function f(x){return x+1;}',model={revisionSha256,components:[{id:'first',language:'javascript',path:'fixture.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'last',language,path:p.path,source,sourceSha256:hash(source),inputs:{x:{min:2,max:4}},from:{component:'first',parameter:'x'}}]},toolchains={[language]:{binary:options.binary,toolchainSha256:options.expectedToolchainSha256}};
   const r=await verifyClosedIntegerPipeline(model,{solver,toolchains});assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:6});assert.equal(r.interfaceRuntimeQualified,false);
   const pAdapter=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains}),b=pAdapter.bind({path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify(model))});assert.equal((await pAdapter.observe(b)).status,'PIPELINE_MODELS_COMPOSED');
  }

  const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
  const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
  const root=await mkdtemp(join(tmpdir(),'testlab-native-single-intake-'));const intake=join(root,'intake');await mkdir(intake,{mode:0o700});const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
  try{
   const tenantId='native-tenant',files=[{path:p.path,source:Buffer.from(source)}],row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:path=>[files.find(f=>f.path===path).source]});
   const input={admission,tenantId,submissionId:row.id,files,componentPath:p.path,approvedAdapters:[language+'-closed-integer-interval'],adapterOptions:options},selected=prepareSubmittedIntegerIntervalCheck(input);
   assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
   assert.equal(prepareSubmittedLoopProgressCheck({...input,approvedAdapters:[language+'-closed-loop-progress']}).status,'UNSUPPORTED_COMPONENT');
  }finally{admission.close();await rm(root,{recursive:true,force:true});}
 });
}
