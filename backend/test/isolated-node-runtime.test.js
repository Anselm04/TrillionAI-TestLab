import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp,mkdir,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createNodeProfileRuntime} from '../src/node-profile-runtime.js';
import {nodeProfileDefinition} from '../src/node-execution-review.js';

test('remote runtime rejects forged evidence without local execution fallback',async t=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'testlab-remote-runtime-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'source');
 await mkdir(workspaceRoot);
 const profile={id:'approved',project:'fixture',revisionSha256:'a'.repeat(64),kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
 const expected={runId:'12345678-1234-1234-1234-123456789abc',profileId:profile.id,definitionSha256:nodeProfileDefinition(profile),revisionSha256:profile.revisionSha256};
 const worker=generateKeyPairSync('ed25519');
 const reviewer=generateKeyPairSync('ed25519');
 let remoteCalls=0,localCalls=0;
 const options={profiles:[profile],workspaceRoot,snapshotRoot:join(root,'snapshots'),reportRoot:join(root,'reports'),bundleRoot:join(root,'bundles'),workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,review:async()=>{throw Error('Unexpected review');},checkCapacity:async()=>true,execute:async()=>{localCalls++;throw Error('Unexpected local execution');},dispatchWorker:async()=>{remoteCalls++;return {report:{status:'PASSED'},attestation:{signature:'forged'}};}};
 const runtime=await createNodeProfileRuntime(options);
 await assert.rejects(runtime.profiles[0].execute(expected),/Invalid remote worker evidence/);
 assert.equal(remoteCalls,1);
 assert.equal(localCalls,0);
 await assert.rejects(runtime.readBundle(expected.runId),{code:'ENOENT'});
 await assert.rejects(createNodeProfileRuntime({...options,workerPrivateKey:worker.privateKey}),/Exclusive remote worker configuration/);
 await assert.rejects(runtime.profiles[0].execute(expected,AbortSignal.abort()),{name:'AbortError'});
 assert.equal(remoteCalls,1);
});
