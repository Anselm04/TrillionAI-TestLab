import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {registeredScriptIntervalToolchainSha256} from '../src/integer-interval-sample-adapter.js';
import {registerGoIntervalToolchain} from '../src/go-interval-analysis.js';
import {registerPythonIntervalToolchain} from '../src/python-interval-analysis.js';
import {attestSample,sampleDefinition,reviewSample,verifySampleDecision,verifySampleAttestation} from '../src/isolated-sample-assurance.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),inputs={x:{min:-2,max:7}};
const source={javascript:'function probe(x){let y=x+1;if(y<5){y=y*2;}else{y=y-1;}return y;}',typescript:'function probe(x:number):number{let y=x+1;if(y<5){y=y*2;}else{y=y-1;}return y;}',python:'def probe(x: int) -> int:\n    y = x + 1\n    if y < 5:\n        y = y * 2\n    else:\n        y = y - 1\n    return y\n',go:'package probe\nfunc probe(x int64) int64 { var y int64=x+1; if y<5 { y=y*2 } else { y=y-1 }; return y }'};
const exts={javascript:'js',typescript:'ts',python:'py',go:'go'};
export async function intervalSampleOptions(language){
 if(language==='go'){
  const binary=process.env.TESTLAB_GO_INTERVAL_WORKER??process.env.TESTLAB_GO_SYNTAX;
  const pin=await registerGoIntervalToolchain({workerPath:binary});return {inputs,expectedToolchainSha256:pin.toolchainSha256,binary};
 }
 if(language==='python'){
  const binary=process.env.TESTLAB_PYTHON_SCALAR_BIN;
  const pin=await registerPythonIntervalToolchain({pythonPath:binary});return {inputs,expectedToolchainSha256:pin.toolchainSha256,binary};
 }
 return {inputs,expectedToolchainSha256:registeredScriptIntervalToolchainSha256};
}
for(const language of Object.keys(source))test('actual submitted '+language+' closed integer interval integrates with signed sample assurance and configuration binding',{skip:language==='go'&&!(process.env.TESTLAB_GO_INTERVAL_WORKER||process.env.TESTLAB_GO_SYNTAX)||language==='python'&&!process.env.TESTLAB_PYTHON_SCALAR_BIN,timeout:60000},async()=>{
 const options=await intervalSampleOptions(language),adapter=sampleAssuranceAdapter(language+'-closed-integer-interval',options),sample={path:'fixture.'+exts[language],revisionSha256:hash('revision'),source:Buffer.from(source[language])};
 const {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'INTERVALS_OBSERVED',JSON.stringify(report));assert.deepEqual(report.observation.returnInterval,{min:-2,max:8});assert.equal(report.executed,false);
 assert.deepEqual(adapter.canonicalize(report,bound),report);
 const changed=sampleAssuranceAdapter(language+'-closed-integer-interval',{...options,inputs:{x:{min:0,max:7}}});
 assert.notEqual(sampleDefinition(changed,sample).definitionSha256,definitionSha256);assert.equal(changed.canonicalize(report,bound),null);
 const forged=structuredClone(report);forged.observation.trace.at(-1).range.endByte=999999;assert.equal(adapter.canonicalize(forged,bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003};
 const expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:bound.revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 assert.equal(verifySampleAttestation({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,workerUid:1002}),true);
 assert.equal(verifySampleAttestation({adapter:changed,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,workerUid:1002}),false);
 const reviewed=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(reviewed.decision.body.decision,'ACCEPTED');assert.equal(reviewed.decision.body.productionReady,false);
 assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:reviewed.decision,independentReport:reviewed.independentReport}),true);
});

test('protected staged submission interval selection binds full inventory, approved single component and operator domain',async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerIntervalCheck}=await import('../src/submission-interval-check.js');
 const root=await mkdtemp(join(tmpdir(),'interval-intake-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const intake=join(root,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(root,'admission.sqlite'));t.after(()=>admission.close());
 const tenantId='tenant-a',files=[{path:'probe.js',source:Buffer.from(source.javascript)},{path:'other.txt',source:Buffer.from('nonselected')}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:path=>[files.find(f=>f.path===path).source]});
 const input={admission,tenantId,submissionId:row.id,files,componentPath:'probe.js',approvedAdapters:['javascript-closed-integer-interval'],adapterOptions:await intervalSampleOptions('javascript')};
 const selected=prepareSubmittedIntegerIntervalCheck(input);assert.equal(selected.status,'SELECTED',JSON.stringify(selected));assert.equal(selected.revisionSha256,row.revisionSha256);
 assert.equal(selected.executionAuthorized,false);assert.deepEqual((await selected.adapter.observe(selected.adapter.bind(selected.sample))).observation.returnInterval,{min:-2,max:8});
 assert.equal(prepareSubmittedIntegerIntervalCheck({...input,componentPath:'other.txt'}).status,'UNSUPPORTED_COMPONENT');
 assert.equal(prepareSubmittedIntegerIntervalCheck({...input,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,tenantId:'foreign'}),/staged submission/i);
 const bad=structuredClone(files);bad[1].source[0]^=1;assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...input,files:bad}),/integrity mismatch/);
});

test('approved return bounds are part of the reviewed definition; too narrow abstract bounds remain inconclusive',async()=>{
 const options=await intervalSampleOptions('javascript'),name='javascript-closed-integer-interval',sample={path:'test.js',revisionSha256:hash('bound-revision'),source:Buffer.from(source.javascript)};
 const original=sampleAssuranceAdapter(name,options),good=sampleAssuranceAdapter(name,{...options,expectedInterval:{min:-2,max:8}}),tight=sampleAssuranceAdapter(name,{...options,expectedInterval:{min:0,max:7}});
 const a=sampleDefinition(original,sample),b=sampleDefinition(good,sample),c=sampleDefinition(tight,sample);
 assert.equal(new Set([a.definitionSha256,b.definitionSha256,c.definitionSha256]).size,3);
 const observed=await good.observe(b.bound);assert.equal(observed.status,'INTERVAL_BOUND_CONFIRMED');assert.equal(good.canonicalize(observed,b.bound).status,'INTERVAL_BOUND_CONFIRMED');
 assert.equal(tight.canonicalize(observed,c.bound),null);
 const rejected=await tight.observe(c.bound);assert.equal(rejected.status,'INCONCLUSIVE');assert.equal(rejected.reason,'ABSTRACT_BOUND_NOT_CONFIRMED');
 const tampered=structuredClone(observed);tampered.observation.returnInterval.min=-3;tampered.observation.trace.at(-1).interval.min=-3;assert.equal(good.canonicalize(tampered,b.bound),null);
});
