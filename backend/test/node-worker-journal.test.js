import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createDurableNodeWorker} from '../src/node-worker-journal.js';

test('completed worker receipt survives restart without execution replay',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-worker-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const database=join(root,'worker.sqlite');
 const expected={runId:'job-1',profileId:'pinned'};
 let calls=0;
 const execute=async()=>({report:{status:'PASSED'},sequence:++calls});
 let worker=createDurableNodeWorker({database,execute});
 const first=await worker.execute(expected);
 worker.close();
 worker=createDurableNodeWorker({database,execute});
 try{
  assert.deepEqual(worker.lookup(expected),{status:'RECORDED',result:first});
  assert.deepEqual(worker.lookup({runId:'unknown'}),{status:'NOT_FOUND'});
  assert.throws(()=>worker.lookup({...expected,profileId:'changed'}),/Replaced/);
  assert.deepEqual(await worker.execute(expected),first);
  assert.equal(calls,1);
  await assert.rejects(worker.execute({...expected,profileId:'changed'}),/Replaced/);
 }finally{worker.close();}
});
test('interrupted worker never replays after restart',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-worker-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const database=join(root,'worker.sqlite');
 const expected={runId:'job-2',profileId:'pinned'};
 const controller=new AbortController();
 let worker=createDurableNodeWorker({database,execute:async()=>{controller.abort();return {report:{status:'PASSED'}};}});
 await assert.rejects(worker.execute(expected,controller.signal),/interrupted/);
 worker.close();
 let calls=0;
 worker=createDurableNodeWorker({database,execute:async()=>{calls++;}});
 try{
  assert.deepEqual(worker.lookup(expected),{status:'UNCERTAIN'});
  await assert.rejects(worker.execute(expected),/interrupted/);
  assert.equal(calls,0);
 }finally{worker.close();}
});
