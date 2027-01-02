import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerRubyIntervalToolchain,analyzeRubyIntegerIntervals,verifyRubyIntegerInterval} from '../src/ruby-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const binary=process.env.TESTLAB_RUBY_STATIC_BIN,source=(op,c)=>'def probe(x)\n  x '+op+' '+c+'\nend\n';
test('actual RUBY native AST and declared primitive integer inputs verify a declared safe integer model',{skip:!binary,timeout:120000},async()=>{
 const t=await registerRubyIntervalToolchain(),request=(s,inputs={x:{min:0,max:4}})=>({source:s,sourceSha256:hash(s),revisionSha256,path:'fixture.rb',inputs,expectedToolchainSha256:t.toolchainSha256});
 for(const [op,c,expected] of [['+',2,{min:2,max:6}],['-',2,{min:-2,max:2}],['*',3,{min:0,max:12}]]){
  const s=source(op,c),r=await analyzeRubyIntegerIntervals(request(s));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,expected);assert.equal(r.executedCustomerSource,false);const range=r.trace.at(-1).sourceStatementRange;assert.equal(s.slice(range.startByte,range.endByte),'x '+op+' '+c);
 }
 for(const s of [source('/',2),'def probe(x)\n  external(x)\nend\n','def probe(x)\n  x + 2\nend\nprobe(4)\n'])assert.equal((await analyzeRubyIntegerIntervals(request(s))).reason,'OUTSIDE_CLOSED_RUBY_INTEGER_GRAMMAR');
 assert.notEqual((await analyzeRubyIntegerIntervals(request(source('+',2),{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeRubyIntegerIntervals({...request(source('+',2)),expectedToolchainSha256:'b'.repeat(64)})).reason,'RUBY_INTERVAL_TOOLCHAIN_MISMATCH');
 if(solver.library){const p=await verifyRubyIntegerInterval(request(source('+',2)),solver);assert.equal(p.status,'CLOSED_RUBY_INTERVAL_MODEL_VERIFIED',JSON.stringify(p));assert.equal(p.sourceProved,false);assert.equal((await verifyRubyIntegerInterval(request(source('+',2)),solver,{claimedInterval:{min:2,max:5}})).status,'INCONCLUSIVE');}
});
test('signed RUBY interval and declared pipeline bind exact source without invoking customer functions',{skip:!binary,timeout:120000},async()=>{
 const t=await registerRubyIntervalToolchain(),s=source('+',2),options={binary:t.native.binary.path,expectedToolchainSha256:t.toolchainSha256,inputs:{x:{min:0,max:4}},expectedInterval:{min:2,max:6}},adapter=sampleAssuranceAdapter('ruby-closed-integer-interval',options),sample={path:'fixture.rb',revisionSha256,source:Buffer.from(s)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(report));assert.equal(report.executed,false);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 if(solver.library){
  const js='function f(x){return x+1;}',model={revisionSha256,components:[{id:'first',language:'javascript',path:'fixture.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'last',language:'ruby',path:'fixture.rb',source:s,sourceSha256:hash(s),inputs:{x:{min:2,max:4}},from:{component:'first',parameter:'x'}}]},toolchains={ruby:{binary:options.binary,toolchainSha256:options.expectedToolchainSha256}};
  const r=await verifyClosedIntegerPipeline(model,{solver,toolchains});assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:6});assert.equal(r.interfaceRuntimeQualified,false);
 }
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck}=await import('../src/submission-interval-check.js');
 const root=await mkdtemp(join(tmpdir(),'testlab-ruby-model-intake-'));const intake=join(root,'intake');await mkdir(intake,{mode:0o700});const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
 try{
  const tenantId='ruby-tenant',files=[{path:'fixture.rb',source:Buffer.from(s)}],row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:path=>[files.find(f=>f.path===path).source]});
  const input={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.rb',approvedAdapters:['ruby-closed-integer-interval'],adapterOptions:options},selected=prepareSubmittedIntegerIntervalCheck(input);
  assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);assert.equal((await selected.adapter.observe(selected.adapter.bind(selected.sample))).status,'INTERVAL_BOUND_CONFIRMED');
  assert.equal(prepareSubmittedLoopProgressCheck({...input,approvedAdapters:['ruby-closed-loop-progress']}).status,'UNSUPPORTED_COMPONENT');
 }finally{admission.close();await rm(root,{recursive:true,force:true});}

});

test('protected Ruby finite source and composed pipeline bind matching signatures and refuse changed paths or native pins',{skip:!binary||!solver.library,timeout:120000},async()=>{
 const {signBoundSourceSpecificationRole}=await import('../src/finite-source-specification.js'),{signFiniteSpecificationRole}=await import('../src/finite-specification-coverage.js');
 const t=await registerRubyIntervalToolchain(),s=source('+',2),pin={binary:t.native.binary.path,toolchainSha256:t.toolchainSha256},toolchains={ruby:pin};
 const specification={revisionSha256,domain:[{name:'x',min:0,max:1}],assumption:{op:'true'},clauses:[{id:'zero',authority:'independent-contract',guard:{op:'eq',left:{var:'x'},right:{value:0}},expect:2},{id:'one',authority:'independent-contract',guard:{op:'eq',left:{var:'x'},right:{value:1}},expect:3}]};
 const input={language:'ruby',path:'fixture.rb',source:s,sourceSha256:hash(s),revisionSha256,expectedToolchainSha256:pin.toolchainSha256,specification};
 const a=generateKeyPairSync('ed25519'),r=generateKeyPairSync('ed25519'),keys={authorPublicKey:a.publicKey,reviewerPublicKey:r.publicKey},both=(v,signer)=>({authorSignature:signer(v,{role:'author',privateKey:a.privateKey,...keys}),reviewerSignature:signer(v,{role:'reviewer',privateKey:r.privateKey,...keys})});
 const options={language:'ruby',expectedToolchainSha256:pin.toolchainSha256,solver,toolchains,specification,sourceApproval:both(input,signBoundSourceSpecificationRole),specificationApproval:both(specification,signFiniteSpecificationRole),authorPublicKeyPem:a.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:r.publicKey.export({type:'spki',format:'pem'})};
 const adapter=sampleAssuranceAdapter('closed-finite-source-specification',options),sample={path:'fixture.rb',revisionSha256,source:Buffer.from(s)},bound=adapter.bind(sample),report=await adapter.observe(bound);
 assert.equal(report.status,'FINITE_SOURCE_SPEC_MATCHED',JSON.stringify(report));assert.deepEqual(adapter.canonicalize(report,bound),report);
 assert.throws(()=>adapter.bind({...sample,path:'fixture.php'}),/Exact finite source sample/);
 const bad=structuredClone(report);bad.observation.modelQueries[0].proofIdentitySha256='b'.repeat(64);assert.equal(adapter.canonicalize(bad,bound),null);
 const js='function f(x){return x+1;}',model={revisionSha256,components:[{id:'first',language:'javascript',path:'fixture.js',source:js,sourceSha256:hash(js),inputs:{x:{min:1,max:3}}},{id:'last',language:'ruby',path:'fixture.rb',source:s,sourceSha256:hash(s),inputs:{x:{min:2,max:4}},from:{component:'first',parameter:'x'}}]};
 const pa=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains}),ps={path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify(model))},pb=pa.bind(ps),pr=await pa.observe(pb);
 assert.equal(pr.status,'PIPELINE_MODELS_COMPOSED',JSON.stringify(pr));assert.deepEqual(pa.canonicalize(pr,pb),pr);assert.deepEqual(pr.observation.returnInterval,{min:4,max:6});
 const tampered=structuredClone(pr);tampered.observation.observations[1].toolchainSha256='b'.repeat(64);assert.equal(pa.canonicalize(tampered,pb),null);
 const swapped=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains:{ruby:{...pin,toolchainSha256:'b'.repeat(64)}}});
 assert.equal((await swapped.observe(swapped.bind(ps))).status,'INCONCLUSIVE');
});
