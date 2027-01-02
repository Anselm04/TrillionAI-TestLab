import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerDartIntervalToolchain,analyzeDartIntegerIntervals,verifyDartIntegerInterval,proveDartIntegerLoopProgress} from '../src/dart-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const source='int f(int x){int y=x+1;if(y<5){y=y*2;}else{y=y-1;}return y;}';
const loop='int f(int x){while(x<5){x=x+2;}return x;}';
test('actual enrolled Dart analyzer binds all restricted integer declarations, references and original ranges',{skip:!process.env.TESTLAB_DART_BIN,timeout:120000},async()=>{
 const t=await registerDartIntervalToolchain(),req=(source,inputs={x:{min:-2,max:7}})=>({source,sourceSha256:hash(source),revisionSha256,path:'fixture.dart',inputs,expectedToolchainSha256:t.toolchainSha256});
 const r=await analyzeDartIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-2,max:8});
 const ret=r.trace.at(-1).sourceStatementRange;assert.equal(source.slice(ret.startByte,ret.endByte),'return y;');
 for(const bad of ['int f(int x){return g(x);}','int f(int x){return x~/2;}','int f(int x){if(x<3){int y=2;x=y;}return x;}','int f(int x){return x+0x10;}','int f(int x){return x++ + 1;}','int f(int x){return x-- - 1;}','// ignore_for_file: undefined_identifier\nint f(int x){return y;}','int f(int x){return x;} int g(int y){return y;}']){
  assert.notEqual((await analyzeDartIntegerIntervals(req(bad))).status,'INTERVALS_OBSERVED',bad);
 }
 assert.notEqual((await analyzeDartIntegerIntervals(req('int f(int x){return x+1;}',{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeDartIntegerIntervals({...req(source),expectedToolchainSha256:'0'.repeat(64)})).reason,'DART_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){
  const p=await verifyDartIntegerInterval(req(source),solver);assert.equal(p.status,'CLOSED_DART_INTERVAL_MODEL_VERIFIED',JSON.stringify(p));assert.equal(p.sourceProved,false);
  assert.equal((await verifyDartIntegerInterval(req(source),solver,{claimedInterval:{min:0,max:7}})).status,'INCONCLUSIVE');
  const l=await proveDartIntegerLoopProgress(req(loop,{x:{min:-3,max:7}}),solver);assert.equal(l.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(l));assert.equal(l.proof.bound,4);assert.equal(loop.slice(l.proof.range.startByte,l.proof.range.endByte),'while(x<5){x=x+2;}');
 }
});
test('actual Dart profile independent signed replay binds approved bounds and composes declared JS/Dart interfaces',{skip:!process.env.TESTLAB_DART_BIN,timeout:120000},async()=>{
 const t=await registerDartIntervalToolchain(),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:t.toolchainSha256,binary:t.native.components.binary.path};
 const adapter=sampleAssuranceAdapter('dart-closed-integer-interval',{...options,expectedInterval:{min:-2,max:8}}),sample={path:'fixture.dart',revisionSha256,source:Buffer.from(source)}, {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.equal(report.executed,false);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
 if(solver.library){
  const l=sampleAssuranceAdapter('dart-closed-loop-progress',{...options,inputs:{x:{min:-3,max:7}},maxIterations:4,solver}),b=l.bind({...sample,source:Buffer.from(loop)}),o=await l.observe(b);assert.equal(o.status,'LOOP_BOUND_CONFIRMED',JSON.stringify(o));assert.equal(o.observation.proof.bound,4);
  const js='function f(x){return x+1;}',dart='int f(int x){return x*2;}';
  const r=await verifyClosedIntegerPipeline({revisionSha256,components:[{id:'a',language:'javascript',path:'a.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'b',language:'dart',path:'b.dart',source:dart,sourceSha256:hash(dart),inputs:{x:{min:2,max:4}},from:{component:'a',parameter:'x'}}]},{solver,toolchains:{dart:{binary:t.native.components.binary.path,toolchainSha256:t.toolchainSha256}}});
  assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:8});assert.equal(r.interfaceRuntimeQualified,false);
 }
});
test('protected staged Dart interval selects only the approved exact source and rejects replacement data',{skip:!process.env.TESTLAB_DART_BIN,timeout:60000},async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-dart-interval-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='dart-tenant',files=[{path:'fixture.dart',source:Buffer.from(source)}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const tool=await registerDartIntervalToolchain(),input={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.dart',approvedAdapters:['dart-closed-integer-interval'],adapterOptions:{inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.components.binary.path,expectedInterval:{min:-2,max:8}}};
 const selected=prepareSubmittedIntegerIntervalCheck(input);assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);
 assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
 assert.equal(prepareSubmittedIntegerIntervalCheck({...input,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,files:[{path:'fixture.dart',source:Buffer.from(source.replace('x+1','x+2'))}]}),/integrity mismatch/);
});
