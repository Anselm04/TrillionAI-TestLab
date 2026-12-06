import test from 'node:test';
import assert from 'node:assert/strict';
import {createNodeWorkerService,createNodeWorkerClient} from '../src/node-worker-transport.js';

test('worker transport authenticates controller and rejects invalid requests',async t=>{
 const token='a'.repeat(64);
 let calls=0;
 const service=createNodeWorkerService({token,execute:async input=>{calls++;return {received:input};}});
 const address=await service.listen();
 t.after(()=>new Promise(resolve=>service.server.close(resolve)));
 assert.equal(address.address,'127.0.0.1');
 const url='http://127.0.0.1:'+address.port+'/node-worker';
 const send=(headers,body='{}')=>fetch(url,{method:'POST',headers,body});
 let response=await send({'content-type':'application/json'});
 assert.equal(response.status,401);
 await response.text();
 response=await send({authorization:'Bearer '+'b'.repeat(64),'content-type':'application/json'});
 assert.equal(response.status,401);
 await response.text();
 response=await send({authorization:'Bearer '+token,'content-type':'text/plain'});
 assert.equal(response.status,415);
 await response.text();
 assert.equal(calls,0);
 const client=createNodeWorkerClient({port:address.port,token});
 assert.deepEqual(await client({runId:'fixture'}),{received:{runId:'fixture'}});
 assert.equal(calls,1);
 await assert.rejects(client({data:'x'.repeat(1024*1024)}),/limit/);
 assert.equal(calls,1);
});
