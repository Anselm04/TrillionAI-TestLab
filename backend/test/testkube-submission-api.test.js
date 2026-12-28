import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';

test('authenticated overlapping submissions are admitted with bounded backpressure', async t => {
  let calls=0, active=0, peak=0;
  let release, entered;
  const gate=new Promise(r=>{release=r;});
  const firstEntered=new Promise(r=>{entered=r;});
  const engine=http.createServer(async(req,res)=>{
    const fail=(status)=>{if(!res.headersSent)res.writeHead(status);res.end();};
    try{
      if(req.method!=='POST'||req.url!=='/v1/tests/smoke/executions')return fail(404);
      const number=++calls;
      peak=Math.max(peak,++active);
      const chunks=[];
      for await(const chunk of req)chunks.push(chunk);
      let body;
      try{body=JSON.parse(Buffer.concat(chunks).toString('utf8'));}
      catch{active--;return fail(400);}
      if(typeof body?.name!=='string'){active--;return fail(400);}
      if(number===1){entered();await gate;}
      active--;
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify({id:'id-'+number,number,name:body.name+'-'+number,testName:'smoke',executionResult:{status:'queued'}}));
    }catch{if(active>0)active--;fail(500);}
  });
  await new Promise(r=>engine.listen(0,'127.0.0.1',r));
  t.after(()=>{release();engine.closeAllConnections();return new Promise(r=>engine.close(r));});
  const token='local-test-token-not-a-production-secret';
  const child=spawn(process.execPath,['src/server.js'],{cwd:new URL('..',import.meta.url),env:{...process.env,PORT:'0',TESTLAB_HOST:'127.0.0.1',TESTLAB_TOKEN:token,TESTLAB_TESTKUBE_ORIGIN:'http://127.0.0.1:'+engine.address().port,TESTLAB_TESTKUBE_TESTS:'smoke'},stdio:['ignore','pipe','pipe']});
  t.after(async()=>{if(child.exitCode===null){child.kill();await once(child,'exit');}});
  let logs='';
  child.stderr.on('data',chunk=>{logs+=chunk;});
  const url=await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('API startup timeout '+logs)),5000);
    child.once('exit',()=>{clearTimeout(timer);reject(Error('API exited '+logs));});
    child.stdout.on('data',chunk=>{
      logs+=chunk;
      const match=/http:\/\/127\.0\.0\.1:\d+/.exec(logs);
      if(match){clearTimeout(timer);resolve(match[0]);}
    });
  });
  assert.equal((await fetch(url+'/health')).ok,true);
  const submit=(auth=token)=>fetch(url+'/testkube/executions',{method:'POST',headers:{authorization:'Bearer '+auth,'content-type':'application/json'},body:JSON.stringify({testName:'smoke'}),signal:AbortSignal.timeout(5000)});
  const first=submit();await firstEntered;
  const second=submit();
  await delay(100);
  assert.equal((await submit('invalid')).status,401);
  assert.equal((await submit()).status,429);
  release();
  const responses=await Promise.all([first,second]);
  assert.deepEqual(responses.map(r=>r.status),[202,202]);
  const results=await Promise.all(responses.map(r=>r.json()));
  assert.notEqual(results[0].executionId,results[1].executionId);
  assert.equal(peak,1);
  assert.equal(calls,2);
  assert.equal((await submit()).status,202);
});
