import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {createNodeWorkerExecution} from '../src/node-worker-execution.js';
import {nodeProfileDefinition} from '../src/node-execution-review.js';
const profile={id:'approved',project:'fixture',revisionSha256:'a'.repeat(64),kernelSha256:'b'.repeat(64),initrdSha256:'c'.repeat(64)};
const expected={runId:'12345678-1234-1234-1234-123456789abc',profileId:profile.id,revisionSha256:profile.revisionSha256,definitionSha256:nodeProfileDefinition(profile)};
const {privateKey}=generateKeyPairSync('ed25519');
test('worker rejects unknown, changed, extra and cancelled contexts before execution',async()=>{
 let calls=0;
 const run=createNodeWorkerExecution({profiles:[profile],workerPrivateKey:privateKey,execute:async()=>{calls++;}});
 for(const input of [{...expected,profileId:'unknown'},{...expected,revisionSha256:'d'.repeat(64)},{...expected,command:'other'},{...expected,runId:'bad'}])await assert.rejects(run(input),/context/);
 await assert.rejects(run(expected,AbortSignal.abort()),/context/);
 assert.equal(calls,0);
});
test('worker refuses overlapping execution and releases slot on failure',async()=>{
 let release;
 const pending=new Promise(resolve=>{release=resolve;});
 const run=createNodeWorkerExecution({profiles:[profile],workerPrivateKey:privateKey,execute:async()=>{await pending;throw Error('fixture failure');}});
 const first=run(expected);
 await assert.rejects(run(expected),/busy/);
 release();
 await assert.rejects(first,/fixture failure/);
 await assert.rejects(run(expected),/fixture failure/);
});
test('worker refuses duplicate profiles and public signing keys',()=>{
 assert.throws(()=>createNodeWorkerExecution({profiles:[profile,profile],workerPrivateKey:privateKey,execute:async()=>{}}),/Duplicate/);
 const {publicKey}=generateKeyPairSync('ed25519');
 assert.throws(()=>createNodeWorkerExecution({profiles:[profile],workerPrivateKey:publicKey,execute:async()=>{}}),/configuration/);
});
