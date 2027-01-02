import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerRustIntervalToolchain,analyzeRustIntegerIntervals,verifyRustIntegerInterval,proveRustIntegerLoopProgress} from '../src/rust-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const source='pub fn f(x:i64)->i64 {let mut y:i64=x+1;if y<5 {y=y*2;} else {y=y-1;}return y;}';
const loop='pub fn f(mut x:i64)->i64 {while x<5 {x=x+2;}return x;}';
test('actual native rustc MIR confirms restricted signed i64 declarations and exact normalized intervals',{skip:!process.env.TESTLAB_RUSTC,timeout:240000},async()=>{
 const t=await registerRustIntervalToolchain(),req=(source,inputs={x:{min:-2,max:7}})=>({source,sourceSha256:hash(source),revisionSha256,path:'fixture.rs',inputs,expectedToolchainSha256:t.toolchainSha256});
 const r=await analyzeRustIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-2,max:8});assert.equal(r.executedCustomerSource,false);
 const ret=r.trace.at(-1).sourceStatementRange;assert.equal(source.slice(ret.startByte,ret.endByte),'return y;');
 for(const bad of ['pub fn f(x:i64)->i64 {return g(x);}','pub fn f(x:i64)->i64 {return x/2;}','pub fn f(x:i64)->i64 {if x<3 {let y:i64=2;}return x;}','pub fn f(x:i64)->i64 {x=x+1;return x;}','pub fn f(x:i64)->i64 {let x:i64=2;return x;}','#[path="elsewhere.rs"] mod external; pub fn f(x:i64)->i64{return x;}','pub fn f(x:i32)->i32{return x;}','pub fn f(x:i64)->i64{return x;} fn g(x:i64)->i64{return x;}']){
  assert.equal((await analyzeRustIntegerIntervals(req(bad))).reason,'OUTSIDE_CLOSED_RUST_INTEGER_GRAMMAR',bad);
 }
 assert.notEqual((await analyzeRustIntegerIntervals(req('pub fn f(x:i64)->i64 {return x+1;}',{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeRustIntegerIntervals({...req(source),expectedToolchainSha256:'0'.repeat(64)})).reason,'RUST_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){
  const p=await verifyRustIntegerInterval(req(source),solver);assert.equal(p.status,'CLOSED_RUST_INTERVAL_MODEL_VERIFIED',JSON.stringify(p));assert.equal(p.sourceProved,false);
  assert.equal((await verifyRustIntegerInterval(req(source),solver,{claimedInterval:{min:0,max:7}})).status,'INCONCLUSIVE');
  const l=await proveRustIntegerLoopProgress(req(loop,{x:{min:-3,max:7}}),solver);assert.equal(l.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(l));assert.equal(l.proof.bound,4);assert.equal(loop.slice(l.proof.range.startByte,l.proof.range.endByte),'while x<5 {x=x+2;}');
 }
});
test('actual Rust sample signed replay and declared JS/Rust composition keep bounds protected',{skip:!process.env.TESTLAB_RUSTC,timeout:240000},async()=>{
 const t=await registerRustIntervalToolchain(),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:t.toolchainSha256,binary:t.native.components[0].path};
 const adapter=sampleAssuranceAdapter('rust-closed-integer-interval',{...options,expectedInterval:{min:-2,max:8}}),sample={path:'fixture.rs',revisionSha256,source:Buffer.from(source)}, {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.equal(report.executed,false);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
 if(solver.library){
  const l=sampleAssuranceAdapter('rust-closed-loop-progress',{...options,inputs:{x:{min:-3,max:7}},maxIterations:4,solver}),b=l.bind({...sample,source:Buffer.from(loop)}),o=await l.observe(b);assert.equal(o.status,'LOOP_BOUND_CONFIRMED',JSON.stringify(o));assert.equal(o.observation.proof.bound,4);
  const js='function f(x){return x+1;}',rust='pub fn f(x:i64)->i64{return x*2;}';
  const r=await verifyClosedIntegerPipeline({revisionSha256,components:[{id:'a',language:'javascript',path:'a.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'b',language:'rust',path:'b.rs',source:rust,sourceSha256:hash(rust),inputs:{x:{min:2,max:4}},from:{component:'a',parameter:'x'}}]},{solver,toolchains:{rust:{binary:t.native.components[0].path,toolchainSha256:t.toolchainSha256}}});
  assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:8});assert.equal(r.interfaceRuntimeQualified,false);
 }
});
test('staged Rust interval and progress selectors bind only the operator-selected exact source',{skip:!process.env.TESTLAB_RUSTC,timeout:120000},async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-rust-interval-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='rust-tenant',files=[{path:'fixture.rs',source:Buffer.from(source)},{path:'loop.rs',source:Buffer.from(loop)}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const tool=await registerRustIntervalToolchain(),base={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.rs'},options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.components[0].path};
 const input={...base,approvedAdapters:['rust-closed-integer-interval'],adapterOptions:{...options,expectedInterval:{min:-2,max:8}}},selected=prepareSubmittedIntegerIntervalCheck(input);
 assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);
 assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
 assert.equal(prepareSubmittedIntegerIntervalCheck({...input,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,files:[{path:'fixture.rs',source:Buffer.from(source.replace('x+1','x+2'))},files[1]]}),/integrity mismatch/);
 if(solver.library){const selected=prepareSubmittedLoopProgressCheck({...base,componentPath:'loop.rs',approvedAdapters:['rust-closed-loop-progress'],adapterOptions:{...options,inputs:{x:{min:-3,max:7}},maxIterations:4,solver}});assert.equal(selected.status,'SELECTED');assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'LOOP_BOUND_CONFIRMED');}
});
