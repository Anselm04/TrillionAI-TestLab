import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {proveClosedIntegerLoopProgress} from '../src/closed-integer-loop-progress.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const input=(source,range,path='fixture.js')=>({source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path,inputs:{x:range}});
test('actual Z3 verifies monotone increasing and decreasing loop ranking with exact finite bounds, not general termination',{skip:!config.library,timeout:60000},async()=>{
 const up='function f(x){while(x<5){x=x+2;}return x;}',down='function f(x:number):number{while(x>=2){x=x-3;}return x;}';
 const a=await proveClosedIntegerLoopProgress(input(up,{min:-3,max:7}),config),b=await proveClosedIntegerLoopProgress(input(down,{min:-2,max:11},'fixture.ts'),config);
 assert.equal(a.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(a));assert.equal(a.proof.bound,4);assert.equal(a.proof.direction,'INCREASING');
 assert.equal(b.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(b));assert.equal(b.proof.bound,4);assert.equal(b.proof.direction,'DECREASING');
 assert.equal(a.universalTerminationProved,false);assert.equal(a.sourceProved,false);
 const count=(start,guard,step)=>{let n=0,x=start;while(guard(x)){x+=step;n++;}return n;};
 for(let x=-3;x<=7;x++)assert.ok(count(x,v=>v<5,2)<=a.proof.bound);
 for(let x=-2;x<=11;x++)assert.ok(count(x,v=>v>=2,-3)<=b.proof.bound);
 const no=await proveClosedIntegerLoopProgress(input(up,{min:5,max:9}),config);assert.equal(no.status,'CLOSED_LOOP_GUARD_UNREACHABLE');assert.equal(no.proof.bound,0);
 for(const bad of ['function f(x){while(x<5){x=x-1;}return x;}','function f(x){while(x<5){if(x<0){x=x+1;}}return x;}','function f(x){while(x<5){x=x+0;}return x;}']){
  assert.equal((await proveClosedIntegerLoopProgress(input(bad,{min:0,max:2}),config)).status,'LOOP_PROGRESS_INCONCLUSIVE');
 }
});

test('actual native Go and Python parser-normalized loops retain original UTF-8 ranges and independently checked ranking',{skip:!config.library||!(process.env.TESTLAB_GO_INTERVAL_WORKER||process.env.TESTLAB_GO_SYNTAX)||!process.env.TESTLAB_PYTHON_SCALAR_BIN,timeout:60000},async()=>{
 const {registerGoIntervalToolchain,proveGoIntegerLoopProgress}=await import('../src/go-interval-analysis.js'),{registerPythonIntervalToolchain,provePythonIntegerLoopProgress}=await import('../src/python-interval-analysis.js');
 const workerPath=process.env.TESTLAB_GO_INTERVAL_WORKER??process.env.TESTLAB_GO_SYNTAX,pythonPath=process.env.TESTLAB_PYTHON_SCALAR_BIN,g=await registerGoIntervalToolchain({workerPath}),p=await registerPythonIntervalToolchain({pythonPath});
 const gos='package probe\n// Māori\nfunc f(x int64) int64 { for x<5 { x=x+2 }; return x }';
 const pys='# Māori\ndef f(x: int) -> int:\n    while x >= 2:\n        x = x - 3\n    return x\n';
 for(const [source,path,range,tool,proof,opts,prefix] of [
  [gos,'fixture.go',{min:-3,max:7},g,proveGoIntegerLoopProgress,{workerPath},'for x<5'],
  [pys,'fixture.py',{min:-2,max:11},p,provePythonIntegerLoopProgress,{pythonPath},'while x >= 2']
 ]){
  const r=await proof({...input(source,range,path),expectedToolchainSha256:tool.toolchainSha256},config,opts);
  assert.equal(r.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(r));assert.equal(r.proof.bound,4);
  assert.equal(r.scope.sourceSha256,hash(source));assert.equal(r.proof.range.path,path);
  assert.ok(Buffer.from(source).subarray(r.proof.range.startByte,r.proof.range.endByte).toString().startsWith(prefix));
  assert.equal(r.executedCustomerSource,false);assert.equal(r.universalTerminationProved,false);
 }
});

test('signed submitted loop profile binds requested bound, exact input domain, solver and ranking evidence',{skip:!config.library,timeout:60000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{registeredScriptIntervalToolchainSha256}=await import('../src/integer-interval-sample-adapter.js'),{sampleDefinition,attestSample,reviewSample,verifySampleDecision}=await import('../src/isolated-sample-assurance.js'),{generateKeyPairSync,randomUUID}=await import('node:crypto');
 const options={inputs:{x:{min:-3,max:7}},maxIterations:4,expectedToolchainSha256:registeredScriptIntervalToolchainSha256,solver:config},id='javascript-closed-loop-progress',adapter=sampleAssuranceAdapter(id,options),sample={path:'fixture.js',revisionSha256:'a'.repeat(64),source:Buffer.from('function f(x){while(x<5){x=x+2;}return x;}')};
 const {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);assert.equal(report.status,'LOOP_BOUND_CONFIRMED',JSON.stringify(report));assert.equal(report.observation.proof.bound,4);
 const tight=sampleAssuranceAdapter(id,{...options,maxIterations:3});assert.notEqual(sampleDefinition(tight,sample).definitionSha256,definitionSha256);assert.equal(tight.canonicalize(report,bound),null);
 const rejected=await tight.observe(bound);assert.equal(rejected.status,'INCONCLUSIVE');assert.equal(rejected.reason,'APPROVED_LOOP_BOUND_NOT_CONFIRMED');
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:sample.revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const reviewed=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(reviewed.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:reviewed.decision,independentReport:reviewed.independentReport}),true);
});
