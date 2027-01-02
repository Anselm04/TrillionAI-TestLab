import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerScalaIntervalToolchain,analyzeScalaIntegerIntervals,verifyScalaIntegerInterval} from '../src/scala-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const enabled=process.env.TESTLAB_SCALA_DISTRIBUTION&&process.env.TESTLAB_SCALA_JAVA;
const source='package fixture\ndef probe(x: Long): Long = {\n val y: Long = x + 2L\n y * 3L\n}\n';
test('actual Scala typed Long tree binds each source statement, operand, literal and operator to bounded intervals',{skip:!enabled,timeout:240000},async()=>{
 const t=await registerScalaIntervalToolchain(),req=(source,inputs={x:{min:0,max:4}})=>({source,sourceSha256:hash(source),revisionSha256,path:'fixture.scala',inputs,expectedToolchainSha256:t.toolchainSha256});
 const r=await analyzeScalaIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:6,max:18});assert.equal(r.executedCustomerSource,false);
 const range=r.trace.at(-1).sourceStatementRange;assert.equal(source.slice(range.startByte,range.endByte),'y * 3L');
 const negative='package fixture\ndef probe(x: Long): Long = {\n x - 2L\n}\n';assert.deepEqual((await analyzeScalaIntegerIntervals(req(negative))).returnInterval,{min:-2,max:2});
 for(const s of ['package fixture\ndef probe(x: Int): Int = {\n x + 2\n}\n','package fixture\ndef probe(x: Long): Long = {\n x / 2L\n}\n','package fixture\ndef probe(x: Long): Long = {\n external(x)\n}\n','package fixture\ndef probe(x: Long): Long = {\n var y: Long = x + 2L\n y\n}\n'])assert.equal((await analyzeScalaIntegerIntervals(req(s))).reason,'OUTSIDE_CLOSED_SCALA_LONG_GRAMMAR',s);
 assert.notEqual((await analyzeScalaIntegerIntervals(req(source,{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeScalaIntegerIntervals({...req(source),expectedToolchainSha256:'0'.repeat(64)})).reason,'SCALA_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){
  const v=await verifyScalaIntegerInterval(req(source),solver);assert.equal(v.status,'CLOSED_SCALA_INTERVAL_MODEL_VERIFIED',JSON.stringify(v));assert.equal(v.sourceProved,false);
  assert.equal((await verifyScalaIntegerInterval(req(source),solver,{claimedInterval:{min:6,max:17}})).status,'INCONCLUSIVE');
 }
});
test('signed Scala sample, staged source and declared JS/Scala pipeline preserve exact scope',{skip:!enabled,timeout:240000},async t=>{
 const tool=await registerScalaIntervalToolchain(),options={inputs:{x:{min:0,max:4}},expectedToolchainSha256:tool.toolchainSha256,binary:process.env.TESTLAB_SCALA_DISTRIBUTION,javaBinary:tool.native.java.path,expectedInterval:{min:6,max:18}},adapter=sampleAssuranceAdapter('scala-closed-integer-interval',options),sample={path:'fixture.scala',revisionSha256,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.throws(()=>sampleAssuranceAdapter('scala-closed-integer-interval',{...options,javaBinary:undefined}));
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
 if(solver.library){
  const js='function f(x){return x+1;}',kt='package fixture\ndef f(x: Long): Long = {\n x * 2L\n}\n',pipeline={revisionSha256,components:[{id:'first',language:'javascript',path:'fixture.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'last',language:'scala',path:'fixture.scala',source:kt,sourceSha256:hash(kt),inputs:{x:{min:2,max:4}},from:{component:'first',parameter:'x'}}]},toolchains={scala:{binary:options.binary,javaBinary:options.javaBinary,toolchainSha256:options.expectedToolchainSha256}};
  const r=await verifyClosedIntegerPipeline(pipeline,{solver,toolchains});assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:8});assert.equal(r.interfaceRuntimeQualified,false);
  const pipelineAdapter=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains}),b=pipelineAdapter.bind({path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify(pipeline))});assert.equal((await pipelineAdapter.observe(b)).status,'PIPELINE_MODELS_COMPOSED');
 }
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-scala-interval-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='scala-tenant',files=[{path:'fixture.scala',source:Buffer.from(source)}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const input={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.scala',approvedAdapters:['scala-closed-integer-interval'],adapterOptions:options},selected=prepareSubmittedIntegerIntervalCheck(input);
 assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
 assert.equal(prepareSubmittedLoopProgressCheck({...input,approvedAdapters:['scala-closed-loop-progress']}).status,'UNSUPPORTED_COMPONENT');
 assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,files:[{path:'fixture.scala',source:Buffer.from(source.replace('2L','3L'))}]}),/integrity mismatch/);
});
