import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {createHcieWorkerAdmission} from '../src/hcie-worker-admission.js';
import {createHcieWorkerService} from '../src/hcie-worker-transport.js';
test('private HTTP worker transport enforces credentials, ownership and bounded inputs',async t=>{
 const a='a'.repeat(64),b='b'.repeat(64),taskId='c'.repeat(64);
 let current=null,claims=0;
 const queue={
  claim({leaseMs}){if(current)return null;claims++;return current={taskId,token:randomUUID(),expiresAt:Date.now()+leaseMs};},
  renew({taskId,token,leaseMs}){if(current?.taskId!==taskId||current.token!==token)return null;return {expiresAt:current.expiresAt=Date.now()+leaseMs};},
  defer({taskId,token}){if(current?.taskId!==taskId||current.token!==token)return false;current=null;return true;}
 };
 const admission=createHcieWorkerAdmission({queue,workers:[{workerId:'a',token:a},{workerId:'b',token:b}],checkCapacity:async()=>true});
 const service=createHcieWorkerService({admission});const address=await service.listen();
 t.after(async()=>{service.server.closeAllConnections();await new Promise(r=>service.server.close(r));});
 assert.equal(address.address,'127.0.0.1');
 const request=(path,worker,token,body={},type='application/json')=>fetch('http://127.0.0.1:'+address.port+path,{method:'POST',headers:{'x-worker-id':worker,authorization:'Bearer '+token,'content-type':type},body:JSON.stringify(body)});
 assert.equal((await request('/hcie/claim','a',b)).status,401);
 assert.equal((await request('/hcie/claim','a',a,{tenant:'other'})).status,400);
 assert.equal((await request('/hcie/claim','a',a,{},'text/plain')).status,415);
 assert.equal((await request('/hcie/claim','a',a,{padding:'x'.repeat(2048)})).status,413);
 assert.equal((await request('/unknown','a',a)).status,404);
 assert.equal(claims,0);
 const response=await request('/hcie/claim','a',a);assert.equal(response.status,200);
 const task=(await response.json()).result,lease={taskId:task.taskId,token:task.token};
 assert.equal((await (await request('/hcie/renew','b',b,lease)).json()).result,null);
 assert.equal((await (await request('/hcie/defer','b',b,lease)).json()).result,false);
 assert.ok((await (await request('/hcie/renew','a',a,lease)).json()).result.expiresAt>Date.now());
 assert.equal((await (await request('/hcie/defer','a',a,lease)).json()).result,true);
 assert.equal((await (await request('/hcie/renew','a',a,lease)).json()).result,null);
});
