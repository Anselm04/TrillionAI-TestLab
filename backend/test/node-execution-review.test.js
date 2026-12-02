import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,rm,readFile,writeFile,mkdir} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {makeObservation,sealReport} from '../src/evidence.js';
import {nodeProfileDefinition,attestNodeReport,verifyNodeAttestation,reviewNodeReport,verifyNodeReview} from '../src/node-execution-review.js';
import {NodeReviewJournal} from '../src/node-review-journal.js';
import {createNodeProfileRuntime} from '../src/node-profile-runtime.js';
import {DurableExecution} from '../src/durable-execution.js';
const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
const profile={id:'node-suite',project:'fixture',revisionSha256:'a'.repeat(64),kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
const context=()=>({runId:randomUUID(),profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256:profile.revisionSha256});
function report(status='PASSED'){
 const observation=makeObservation({checkId:'node-built-in-tests',command:'node --test --test-reporter=tap',runnerResult:{exitCode:status==='PASSED'?0:1,output:'fixture'},environment:{engine:'qemu-node-v1',kernelSha256:profile.kernelSha256,initrdSha256:profile.initrdSha256,acceleration:'tcg',network:'none',sourceReadOnly:true,childUid:1000,memoryMiB:1024,cpus:1,nodeVersion:'v22.23.5'}});
 return sealReport({id:randomUUID(),project:profile.project,sourceRevision:{sha:profile.revisionSha256},status,observations:[observation],execution:{engine:'qemu-node-v1',kernelSha256:profile.kernelSha256,initrdSha256:profile.initrdSha256,cleanupVerified:true,network:'disabled',readOnly:true,resourceLimits:true},snapshotCleanupVerified:true,productionReady:false});
}
const attest=(r,c)=>attestNodeReport({report:r,expected:c,profile,workerPrivateKey:worker.privateKey});
const check=(bundle,c)=>verifyNodeReview({...bundle,expected:c,profile,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey});
const review=(r,a,c,rerun=async()=>report(r.status))=>reviewNodeReport({report:r,attestation:a,expected:c,profile,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,rerun});
async function directory(t){const root=await mkdtemp(join(tmpdir(),'node-review-'));t.after(()=>rm(root,{recursive:true,force:true}));return root;}
test('independent signed matching failure stays FAILED; mismatch is signed BLOCKED',async()=>{
 const c=context(),r=report('FAILED'),a=attest(r,c);let executions=0;
 const result=await review(r,a,c,async()=>{executions++;return report('FAILED');});
 assert.equal(executions,1);assert.equal(result.review.body.decision,'EVIDENCE_ACCEPTED');assert.equal(result.review.body.status,'FAILED');assert.equal(check({report:r,attestation:a,...result},c),true);
 const mismatch=await review(r,a,c,async()=>report('PASSED'));assert.equal(mismatch.review.body.decision,'BLOCKED');assert.equal(check({report:r,attestation:a,...mismatch},c),true);
});
test('changed context, revision, guest, signature, review evidence and same signing authority are rejected',async()=>{
 const c=context(),r=report(),a=attest(r,c),result=await review(r,a,c);
 for(const expected of [{...c,runId:randomUUID()},{...c,profileId:'other'},{...c,definitionSha256:'d'.repeat(64)},{...c,revisionSha256:'d'.repeat(64)}])assert.equal(verifyNodeAttestation({attestation:a,report:r,expected,profile,workerPublicKey:worker.publicKey}),false);
 const altered=structuredClone(r);altered.status='FAILED';assert.throws(()=>attest(altered,c));
 const forged=structuredClone(a);forged.signature='x'.repeat(88);assert.equal(check({report:r,attestation:forged,...result},c),false);
 const changed=structuredClone(result);changed.independent.execution.network='enabled';assert.equal(check({report:r,attestation:a,...changed},c),false);
 assert.equal(check({report:r,attestation:a,...result},context()),false);
 await assert.rejects(reviewNodeReport({report:r,attestation:a,expected:c,profile,workerPublicKey:worker.publicKey,reviewerPrivateKey:worker.privateKey,rerun:()=>assert.fail('same authority reran')}));
 await assert.rejects(review(r,a,c,async()=>r));
});
test('review receipt survives restart; changed or uncertain requests never replay',async t=>{
 const root=await directory(t),path=join(root,'db.sqlite'),request={expected:context(),report:report()};request.attestation=attest(request.report,request.expected);
 let j=new NodeReviewJournal(path),calls=0;
 const execute=async()=>{calls++;return review(request.report,request.attestation,request.expected);};
 const receipt=await j.review(request,execute);j.close();j=new NodeReviewJournal(path);
 assert.deepEqual(await j.review(request,execute),receipt);assert.equal(calls,1);
 await assert.rejects(j.review({...request,report:report()},execute));
 const uncertain={...request,expected:context()};await assert.rejects(j.review(uncertain,async()=>{throw Error('interrupted');}));j.close();j=new NodeReviewJournal(path);
 await assert.rejects(j.review(uncertain,()=>assert.fail('uncertain review reran')));j.close();
});
test('durable runtime revalidates signed stored evidence, blocks missing reviewer and detects tampering',async t=>{
 const root=await directory(t),bundleRoot=join(root,'bundles'),workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot);let workerRuns=0,reviewRuns=0;
 const runtime=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),reportRoot:join(root,'reports'),bundleRoot,workerPrivateKey:worker.privateKey,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,execute:async()=>{workerRuns++;return report('FAILED');},review:async body=>review(body.report,body.attestation,body.expected,async()=>{reviewRuns++;return report('FAILED');})});
 const j=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 try{
  const queued=j.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});
  const completed=await j.runNext({expectedRunId:queued.runId,checkCapacity:async()=>true});
  assert.equal(completed.state,'VERIFIED');assert.equal(completed.result.observation.status,'FAILED');assert.equal(workerRuns,1);assert.equal(reviewRuns,1);
  assert.equal(await runtime.verifyStored(completed.result.observation,queued),true);
  const path=join(bundleRoot,queued.runId+'.json'),bundle=JSON.parse(await readFile(path));delete bundle.review;await writeFile(path,JSON.stringify(bundle));
  assert.equal(await runtime.verifyStored(completed.result.observation,queued),false);
 }finally{j.close();}
 const unavailable=await createNodeProfileRuntime({profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),reportRoot:join(root,'reports'),bundleRoot,workerPrivateKey:worker.privateKey,reviewerPublicKey:reviewer.publicKey,checkCapacity:async()=>true,execute:async()=>report(),review:async()=>{throw Error('offline');}});
 const j2=new DurableExecution(join(root,'journal2.sqlite'),{profiles:unavailable.profiles});
 try{j2.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});assert.equal((await j2.runNext({checkCapacity:async()=>true})).state,'BLOCKED');}finally{j2.close();}
});
