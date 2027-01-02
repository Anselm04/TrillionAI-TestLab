import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerSwiftIntervalToolchain,analyzeSwiftIntegerIntervals,verifySwiftIntegerInterval} from '../src/swift-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const source='func f(_ x: Int) -> Int {\n    let y = x + 1\n    return y - 2\n}\n';
test('actual Swift native AST supports exact bounded straight-line integer analysis without arbitrary source execution',{skip:!process.env.TESTLAB_SWIFT_BIN,timeout:180000},async()=>{
 const t=await registerSwiftIntervalToolchain(),req=(source,inputs={x:{min:-2,max:7}})=>({source,sourceSha256:hash(source),revisionSha256,path:'app/fixture.swift',inputs,expectedToolchainSha256:t.toolchainSha256});
 const r=await analyzeSwiftIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-3,max:6});
 const ret=r.trace.at(-1).sourceStatementRange;assert.equal(ret.path,'app/fixture.swift');assert.equal(source.slice(ret.startByte,ret.endByte),'return y - 2');
 for(const bad of [source.replace('x + 1','x + "bad"'),source.replace('y - 2','unknown - 2'),source.replace('x + 1','x * 1'),source.replace('let y = x + 1','var y = x + 1'),'import Foundation\n'+source,source+source.replace('func f','func g')])assert.notEqual((await analyzeSwiftIntegerIntervals(req(bad))).status,'INTERVALS_OBSERVED');
 assert.notEqual((await analyzeSwiftIntegerIntervals(req(source,{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeSwiftIntegerIntervals({...req(source),expectedToolchainSha256:'0'.repeat(64)})).reason,'SWIFT_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){
  const p=await verifySwiftIntegerInterval(req(source),solver);assert.equal(p.status,'CLOSED_SWIFT_INTERVAL_MODEL_VERIFIED',JSON.stringify(p));assert.equal(p.sourceProved,false);
  assert.equal((await verifySwiftIntegerInterval(req(source),solver,{claimedInterval:{min:0,max:5}})).status,'INCONCLUSIVE');
 }
});
test('actual Swift signed interval sample and JS/Swift composition retain scoped approved bounds',{skip:!process.env.TESTLAB_SWIFT_BIN,timeout:180000},async()=>{
 const t=await registerSwiftIntervalToolchain(),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:t.toolchainSha256,binary:t.native.launcher};
 const adapter=sampleAssuranceAdapter('swift-closed-integer-interval',{...options,expectedInterval:{min:-3,max:6}}),sample={path:'fixture.swift',revisionSha256,source:Buffer.from(source)}, {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.equal(report.executed,false);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
 assert.throws(()=>sampleAssuranceAdapter('swift-closed-loop-progress',{...options,solver,maxIterations:4}));
 if(solver.library){
  const js='function f(x){return x+1;}',swift='func f(_ x: Int) -> Int {\n    return x + 2\n}\n';
  const r=await verifyClosedIntegerPipeline({revisionSha256,components:[{id:'a',language:'javascript',path:'a.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'b',language:'swift',path:'b.swift',source:swift,sourceSha256:hash(swift),inputs:{x:{min:2,max:4}},from:{component:'a',parameter:'x'}}]},{solver,toolchains:{swift:{binary:t.native.launcher,toolchainSha256:t.toolchainSha256}}});
  assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:6});assert.equal(r.interfaceRuntimeQualified,false);
 }
});
test('staged native Swift source selection preserves exact manifest, scope and unsupported loop refusal',{skip:!process.env.TESTLAB_SWIFT_BIN,timeout:120000},async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-swift-interval-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='swift-tenant',files=[{path:'fixture.swift',source:Buffer.from(source)}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const tool=await registerSwiftIntervalToolchain(),input={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.swift',approvedAdapters:['swift-closed-integer-interval'],adapterOptions:{inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.launcher,expectedInterval:{min:-3,max:6}}};
 const selected=prepareSubmittedIntegerIntervalCheck(input);assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);
 assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
 assert.equal(prepareSubmittedLoopProgressCheck({...input,approvedAdapters:['swift-closed-loop-progress']}).status,'UNSUPPORTED_COMPONENT');
 assert.equal(prepareSubmittedIntegerIntervalCheck({...input,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,files:[{path:'fixture.swift',source:Buffer.from(source.replace('x + 1','x + 2'))}]}),/integrity mismatch/);
});
