import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerGoIntervalToolchain} from '../src/go-interval-analysis.js';
import {registerPythonIntervalToolchain,verifyPythonIntegerInterval} from '../src/python-interval-analysis.js';
import {verifyClosedIntegerPipeline} from '../src/closed-integer-pipeline.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const go=process.env.TESTLAB_GO_INTERVAL_WORKER??process.env.TESTLAB_GO_SYNTAX,python=process.env.TESTLAB_PYTHON_SCALAR_BIN;
const component=(id,language,path,source,inputs,from)=>({id,language,path,source,sourceSha256:hash(source),inputs,...(from?{from}:{})});
const root=component('root','javascript','root.js','function root(x){return x+2;}',{x:{min:0,max:3}});
const ts=component('scale','typescript','scale.ts','function scale(x:number):number{return x*2;}',{x:{min:2,max:5}},{component:'root',parameter:'x'});
test('actual pinned Z3 independently checks JS/TS declared pipeline bounds and refuses an underdeclared interface',{skip:!solver.library,timeout:60000},async()=>{
 const input={revisionSha256,components:[root,ts]},r=await verifyClosedIntegerPipeline(input,{solver});
 assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:10});assert.equal(r.sourceProved,false);assert.equal(r.interfaces.length,1);
 const tight=structuredClone(input);tight.components[1].inputs.x.max=4;assert.equal((await verifyClosedIntegerPipeline(tight,{solver})).reason,'INTERFACE_BOUND_UNCONFIRMED');
 const cycle=structuredClone(input);cycle.components[1].from.component='scale';assert.equal((await verifyClosedIntegerPipeline(cycle,{solver})).reason,'UNSUPPORTED_PIPELINE_EDGE');
});
test('actual pinned CPython and Go normalization and independent Z3 compose a four-language integer interface',{skip:!solver.library||!go||!python,timeout:60000},async()=>{
 const g=await registerGoIntervalToolchain({workerPath:go}),p=await registerPythonIntervalToolchain({pythonPath:python});
 const py=component('offset','python','offset.py','def offset(x: int) -> int:\n    return x - 3\n',{x:{min:4,max:10}},{component:'scale',parameter:'x'});
 const golang=component('finish','go','finish.go','package probe\nfunc finish(x int64) int64 { return x*3 }',{x:{min:1,max:7}},{component:'offset',parameter:'x'});
 const toolchains={go:{binary:go,toolchainSha256:g.toolchainSha256},python:{binary:python,toolchainSha256:p.toolchainSha256}};
 const r=await verifyClosedIntegerPipeline({revisionSha256,components:[root,ts,py,golang]},{solver,toolchains});
 assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:3,max:21});assert.equal(r.interfaces.length,3);assert.equal(r.observations.length,4);assert.equal(r.interfaceRuntimeQualified,false);
 assert.ok(r.observations.every(x=>x.solver.status==='unsat'&&x.sourceSha256.length===64));
 const narrowed=await verifyPythonIntegerInterval({path:py.path,source:py.source,sourceSha256:py.sourceSha256,revisionSha256,inputs:py.inputs,expectedToolchainSha256:p.toolchainSha256},solver,{pythonPath:python,claimedInterval:{min:2,max:6}});
 assert.equal(narrowed.status,'INCONCLUSIVE');assert.equal(narrowed.reason,'ABSTRACT_BOUND_OR_SAFE_INTERMEDIATE_VIOLATION');
});

test('independently signed pipeline profile binds every source, model query, interface and configured solver',{skip:!solver.library,timeout:60000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{attestSample,reviewSample,sampleDefinition,verifySampleDecision}=await import('../src/isolated-sample-assurance.js'),{generateKeyPairSync,randomUUID}=await import('node:crypto');
 const adapter=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains:{}}),sample={path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify({revisionSha256,components:[root,ts]}))};
 const {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);assert.equal(report.status,'PIPELINE_MODELS_COMPOSED',JSON.stringify(report));assert.deepEqual(report.observation.returnInterval,{min:4,max:10});
 assert.deepEqual(adapter.canonicalize(report,bound),report);
 const changed=structuredClone(report);changed.observation.interfaces[0].produced.max=100;assert.equal(adapter.canonicalize(changed,bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(result.decision.body.productionReady,false);
 assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
});

test('actual staged multi-language pipeline requires operator-selected paths, exact manifest and configured solver',{skip:!solver.library,timeout:60000},async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerPipelineCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-pipeline-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='pipeline-tenant';
 const files=[root,ts].map(x=>({path:x.path,source:Buffer.from(x.source)}));files.push({path:'unrelated.txt',source:Buffer.from('untouched')});
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const components=[root,ts].map(({id,path,inputs,from})=>({id,path,inputs,...(from?{from}:{})}));
 const input={admission,tenantId,submissionId:row.id,files,components,approvedAdapters:['closed-integer-pipeline'],adapterOptions:{solver,toolchains:{}}};
 const selected=prepareSubmittedIntegerPipelineCheck(input);assert.equal(selected.status,'SELECTED',JSON.stringify(selected));assert.equal(selected.revisionSha256,row.revisionSha256);assert.equal(selected.executionAuthorized,false);
 const report=await selected.adapter.observe(selected.adapter.bind(selected.sample));assert.equal(report.status,'PIPELINE_MODELS_COMPOSED');assert.deepEqual(report.observation.returnInterval,{min:4,max:10});
 assert.equal(prepareSubmittedIntegerPipelineCheck({...input,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 const bad=structuredClone(files);bad[2].source[0]^=1;assert.throws(()=>prepareSubmittedIntegerPipelineCheck({...input,files:bad}),/integrity mismatch/);
 assert.throws(()=>prepareSubmittedIntegerPipelineCheck({...input,tenantId:'foreign'}),/staged submission/i);
});
