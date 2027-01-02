import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerPhpIntervalToolchain,analyzePhpIntegerIntervals,verifyPhpIntegerInterval} from '../src/php-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const binary=process.env.TESTLAB_PHP_STATIC_BIN,source=(op,c)=>'<?php\ndeclare(strict_types=1);\nfunction probe(int $x): int {\n    return $x '+op+' '+c+';\n}\n';
test('actual PHP strict native opcodes and integer width verify a declared safe integer model',{skip:!binary,timeout:120000},async()=>{
 const t=await registerPhpIntervalToolchain(),request=(s,inputs={x:{min:0,max:4}})=>({source:s,sourceSha256:hash(s),revisionSha256,path:'fixture.php',inputs,expectedToolchainSha256:t.toolchainSha256});
 for(const [op,c,expected] of [['+',2,{min:2,max:6}],['-',2,{min:-2,max:2}],['*',3,{min:0,max:12}]]){
  const s=source(op,c),r=await analyzePhpIntegerIntervals(request(s));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,expected);assert.equal(r.executedCustomerSource,false);const range=r.trace.at(-1).sourceStatementRange;assert.equal(s.slice(range.startByte,range.endByte),'return $x '+op+' '+c+';');
 }
 for(const s of [source('/',2),'<?php\ndeclare(strict_types=1);\nfunction probe(int $x): int {\n    return external($x);\n}\n','<?php\ndeclare(strict_types=1);\nfunction probe(int $x): int {\n    return $x + 2;\n}\nprobe(4);\n'])assert.equal((await analyzePhpIntegerIntervals(request(s))).reason,'OUTSIDE_CLOSED_PHP_INTEGER_GRAMMAR');
 assert.notEqual((await analyzePhpIntegerIntervals(request(source('+',2),{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzePhpIntegerIntervals({...request(source('+',2)),expectedToolchainSha256:'b'.repeat(64)})).reason,'PHP_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){const p=await verifyPhpIntegerInterval(request(source('+',2)),solver);assert.equal(p.status,'CLOSED_PHP_INTERVAL_MODEL_VERIFIED',JSON.stringify(p));assert.equal(p.sourceProved,false);assert.equal((await verifyPhpIntegerInterval(request(source('+',2)),solver,{claimedInterval:{min:2,max:5}})).status,'INCONCLUSIVE');}
});
test('signed PHP interval and declared pipeline bind exact source without invoking customer functions',{skip:!binary,timeout:120000},async()=>{
 const t=await registerPhpIntervalToolchain(),s=source('+',2),options={binary:t.native.binary.path,expectedToolchainSha256:t.toolchainSha256,inputs:{x:{min:0,max:4}},expectedInterval:{min:2,max:6}},adapter=sampleAssuranceAdapter('php-closed-integer-interval',options),sample={path:'fixture.php',revisionSha256,source:Buffer.from(s)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.equal(report.executed,false);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 if(solver.library){
  const js='function f(x){return x+1;}',model={revisionSha256,components:[{id:'first',language:'javascript',path:'fixture.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'last',language:'php',path:'fixture.php',source:s,sourceSha256:hash(s),inputs:{x:{min:2,max:4}},from:{component:'first',parameter:'x'}}]},toolchains={php:{binary:options.binary,toolchainSha256:options.expectedToolchainSha256}};
  const r=await verifyClosedIntegerPipeline(model,{solver,toolchains});assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:6});assert.equal(r.interfaceRuntimeQualified,false);
 }
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
 const root=await mkdtemp(join(tmpdir(),'testlab-php-model-intake-'));const intake=join(root,'intake');await mkdir(intake,{mode:0o700});const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
 try{
  const tenantId='php-tenant',files=[{path:'fixture.php',source:Buffer.from(s)}],row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:path=>[files.find(f=>f.path===path).source]});
  const input={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.php',approvedAdapters:['php-closed-integer-interval'],adapterOptions:options},selected=prepareSubmittedIntegerIntervalCheck(input);
  assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
  assert.equal(prepareSubmittedLoopProgressCheck({...input,approvedAdapters:['php-closed-loop-progress']}).status,'UNSUPPORTED_COMPONENT');
 }finally{admission.close();await rm(root,{recursive:true,force:true});}

});
