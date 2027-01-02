import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerKotlinIntervalToolchain,analyzeKotlinIntegerIntervals,verifyKotlinIntegerInterval} from '../src/kotlin-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const enabled=process.env.TESTLAB_KOTLIN_BIN&&process.env.TESTLAB_KOTLIN_JAVA;
const source='package fixture\nfun probe(x: Long): Long {\n val y: Long = x + 2L\n return y * 3L\n}\n';
test('actual Kotlin typed Long IR binds each source statement, operand, literal and operator to bounded intervals',{skip:!enabled,timeout:240000},async()=>{
 const t=await registerKotlinIntervalToolchain(),req=(source,inputs={x:{min:0,max:4}})=>({source,sourceSha256:hash(source),revisionSha256,path:'fixture.kt',inputs,expectedToolchainSha256:t.toolchainSha256});
 const r=await analyzeKotlinIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:6,max:18});assert.equal(r.executedCustomerSource,false);
 const range=r.trace.at(-1).sourceStatementRange;assert.equal(source.slice(range.startByte,range.endByte),'return y * 3L');
 const negative='package fixture\nfun probe(x: Long): Long {\n return x - 2L\n}\n';assert.deepEqual((await analyzeKotlinIntegerIntervals(req(negative))).returnInterval,{min:-2,max:2});
 for(const s of ['package fixture\nfun probe(x: Int): Int {\n return x + 2\n}\n','package fixture\nfun probe(x: Long): Long {\n return x / 2L\n}\n','package fixture\nfun probe(x: Long): Long {\n return external(x)\n}\n','package fixture\nfun probe(x: Long): Long {\n var y: Long = x + 2L\n return y\n}\n'])assert.equal((await analyzeKotlinIntegerIntervals(req(s))).reason,'OUTSIDE_CLOSED_KOTLIN_LONG_GRAMMAR',s);
 assert.notEqual((await analyzeKotlinIntegerIntervals(req(source,{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeKotlinIntegerIntervals({...req(source),expectedToolchainSha256:'0'.repeat(64)})).reason,'KOTLIN_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){
  const v=await verifyKotlinIntegerInterval(req(source),solver);assert.equal(v.status,'CLOSED_KOTLIN_INTERVAL_MODEL_VERIFIED',JSON.stringify(v));assert.equal(v.sourceProved,false);
  assert.equal((await verifyKotlinIntegerInterval(req(source),solver,{claimedInterval:{min:6,max:17}})).status,'INCONCLUSIVE');
 }
});
test('signed Kotlin sample, staged source and declared JS/Kotlin pipeline preserve exact scope',{skip:!enabled,timeout:240000},async t=>{
 const tool=await registerKotlinIntervalToolchain(),options={inputs:{x:{min:0,max:4}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.script.path,javaBinary:tool.native.java.path,expectedInterval:{min:6,max:18}},adapter=sampleAssuranceAdapter('kotlin-closed-integer-interval',options),sample={path:'fixture.kt',revisionSha256,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.throws(()=>sampleAssuranceAdapter('kotlin-closed-integer-interval',{...options,javaBinary:undefined}));
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
 if(solver.library){
  const js='function f(x){return x+1;}',kt='package fixture\nfun f(x: Long): Long {\n return x * 2L\n}\n',pipeline={revisionSha256,components:[{id:'first',language:'javascript',path:'fixture.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'last',language:'kotlin',path:'fixture.kt',source:kt,sourceSha256:hash(kt),inputs:{x:{min:2,max:4}},from:{component:'first',parameter:'x'}}]},toolchains={kotlin:{binary:options.binary,javaBinary:options.javaBinary,toolchainSha256:options.expectedToolchainSha256}};
  const r=await verifyClosedIntegerPipeline(pipeline,{solver,toolchains});assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:8});assert.equal(r.interfaceRuntimeQualified,false);
  const pipelineAdapter=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains}),b=pipelineAdapter.bind({path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify(pipeline))});assert.equal((await pipelineAdapter.observe(b)).status,'PIPELINE_MODELS_COMPOSED');
 }
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-kotlin-interval-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='kotlin-tenant',files=[{path:'fixture.kt',source:Buffer.from(source)}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const input={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.kt',approvedAdapters:['kotlin-closed-integer-interval'],adapterOptions:options},selected=prepareSubmittedIntegerIntervalCheck(input);
 assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
 assert.equal(prepareSubmittedLoopProgressCheck({...input,approvedAdapters:['kotlin-closed-loop-progress']}).status,'UNSUPPORTED_COMPONENT');
 assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,files:[{path:'fixture.kt',source:Buffer.from(source.replace('2L','3L'))}]}),/integrity mismatch/);
});
