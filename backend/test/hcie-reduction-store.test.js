import {observationDigest} from '../src/hcie-review-evidence.js';
const reviewed=(task,result)=>({...result,reviewEvidence:{accepted:true,reviewerId:'fixture-reviewer',reviewerDefinitionSha256:'d'.repeat(64),observationSha256:observationDigest(task,result),chunkSha256:task.chunkSha256}});
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {HcieReductionStore,reductionNodeBudget} from '../src/hcie-reduction-store.js';
import {DatabaseSync} from 'node:sqlite';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64),policySha256='b'.repeat(64);
function fixture(t,count=9){
 const dir=mkdtempSync(join(tmpdir(),'hcie-reduce-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const rows=Array.from({length:count},(_,i)=>{const chunkId=hash('chunk'+i),chunkSha256=hash('bytes'+i),status=i===2?'INCOMPLETE':'ANALYZED';return {cursor:i+1,taskId:hash('task'+i),revisionSha256,policySha256,chunkId,chunkSha256,manifestSha256:'c'.repeat(64),path:'src/input',index:i,state:status,result:{status,summary:'observation '+i,chunkId,chunkSha256,policySha256}};});
 for(const row of rows)if(row.state==='ANALYZED')row.result=reviewed(row,row.result);
 const options={revisionSha256,policySha256,fanout:2,expectedCount:count,expectedTaskDigest:hash(rows.map(r=>r.taskId+'\n').join(''))};
 const queue={page:({after,limit})=>{const entries=rows.slice(after,after+limit);return {entries,nextCursor:entries.at(-1)?.cursor??after,hasMore:after+entries.length<rows.length};}};
 return {db:join(dir,'reduce.sqlite'),options,queue,rows};
}
test('bounded reduction persists across restarts and preserves every leaf reference',t=>{
 const f=fixture(t);let s=new HcieReductionStore(f.db,f.options);
 try{
  while(s.ingest({queue:f.queue,limit:2}).status!=='READY_TO_SEAL'){}
  s.seal();assert.equal(s.reduceStep({maxGroups:1}).status,'PROGRESS');s.close();s=new HcieReductionStore(f.db,f.options);
  let r;do{r=s.reduceStep({maxGroups:1});}while(r.status==='PROGRESS');
  assert.equal(r.analyzed,8);assert.equal(r.incomplete,1);
  const found=[];function walk(id){const n=s.getNode(id);if(n.kind==='LEAF'){found.push(n.taskId);if(n.status==='ANALYZED')assert.equal(n.reviewEvidence.reviewerId,'fixture-reviewer');}else n.children.forEach(walk);}walk(r.rootId);
  assert.deepEqual(found,f.rows.map(x=>x.taskId));
 }finally{s.close();}
});
test('pending task blocks manifest sealing and preserves cursor',t=>{
 const f=fixture(t);const s=new HcieReductionStore(f.db,f.options);
 try{f.rows[1].state='LEASED';assert.equal(s.ingest({queue:f.queue}).cursor,1);assert.equal(s.ingest({queue:f.queue}).status,'WAITING');assert.throws(()=>s.seal(),/Incomplete/);f.rows[1].state='ANALYZED';assert.equal(s.ingest({queue:f.queue}).status,'READY_TO_SEAL');assert.equal(s.seal(),true);}finally{s.close();}
});
test('incorrect expected manifest cannot seal',t=>{
 const f=fixture(t,1);const s=new HcieReductionStore(f.db,{...f.options,expectedTaskDigest:'d'.repeat(64)});
 try{s.ingest({queue:f.queue});assert.throws(()=>s.seal(),/manifest mismatch/);assert.throws(()=>s.reduceStep(),/not sealed/);}finally{s.close();}
});
test('single leaf becomes root without fabricating test completion',t=>{
 const f=fixture(t,1);const s=new HcieReductionStore(f.db,f.options);
 try{s.ingest({queue:f.queue});s.seal();const r=s.reduceStep();assert.equal(r.status,'REDUCED');assert.equal(r.testingComplete,false);assert.equal(s.getNode(r.rootId).kind,'LEAF');}finally{s.close();}
});

test('multi-group reduction matches single-group root across level boundaries',t=>{
 const f=fixture(t,257);
 const single=new HcieReductionStore(f.db,f.options);
 const batch=new HcieReductionStore(f.db+'.batch',f.options);
 try{
  for(const s of [single,batch]){
   while(s.ingest({queue:f.queue,limit:128}).status!=='READY_TO_SEAL'){}
   s.seal();
  }
  let a,b;
  do{a=single.reduceStep({maxGroups:1});}while(a.status==='PROGRESS');
  do{b=batch.reduceStep({maxGroups:32});}while(b.status==='PROGRESS');
  assert.equal(a.rootId,b.rootId);
  assert.equal(b.analyzed,256);
  assert.equal(b.incomplete,1);
  assert.deepEqual(single.getNode(a.rootId),batch.getNode(b.rootId));
 }finally{single.close();batch.close();}
});

test('full reduction replay revisits every sealed leaf and stops on rejection or cancelled review',async t=>{
 const f=fixture(t);let store=new HcieReductionStore(f.db,f.options);
 try{
  while(store.ingest({queue:f.queue}).status!=='READY_TO_SEAL'){}
  store.seal();
  let report;
  do{report=store.reduceStep();}while(report.status==='PROGRESS');
  store.close();
  store=new HcieReductionStore(f.db,f.options);
  const visited=[];
  const complete=await store.verifyCoverage(report.rootId,{
   checkCapacity:()=>true,
   reviewLeaf:async node=>{visited.push(node.taskId);return true;}
  });
  assert.deepEqual(visited,f.rows.map(row=>row.taskId));
  assert.equal(complete.analyzed,8);
  assert.equal(complete.incomplete,1);
  assert.match(complete.outcomeSha256,/^[a-f0-9]{64}$/);

  const rejected=[];
  await assert.rejects(store.verifyCoverage(report.rootId,{
   checkCapacity:()=>true,
   reviewLeaf:node=>{rejected.push(node.taskId);return rejected.length<3;}
  }),/leaf review refused/);
  assert.deepEqual(rejected,visited.slice(0,3));

  const stop=new AbortController();
  await assert.rejects(store.verifyCoverage(report.rootId,{
   checkCapacity:()=>true,signal:stop.signal,
   reviewLeaf:(_node,signal)=>{assert.equal(signal,stop.signal);stop.abort();return true;}
  }),/leaf review refused/);
  await assert.rejects(store.verifyCoverage(report.rootId,{
   maxNodes:1,checkCapacity:()=>true,reviewLeaf:()=>true
  }),/Coverage review paused/);
 }finally{store.close();}
});


function finish(store,queue){
 while(store.ingest({queue,limit:256}).status!=='READY_TO_SEAL'){}
 store.seal();
 let report;do{report=store.reduceStep({maxGroups:256});}while(report.status==='PROGRESS');
 return report;
}

test('large SQLite reduction reopens and independently rechecks over 20,000 canonical nodes',async t=>{
 const f=fixture(t,10001);
 let s=new HcieReductionStore(f.db,f.options);
 try{
  const result=finish(s,f.queue),budget=reductionNodeBudget(f.rows.length,f.options.fanout);
  assert.ok(budget>20000);
  s.close();s=new HcieReductionStore(f.db,f.options);
  let visited=0;
  const checked=await s.verifyCoverage(result.rootId,{maxNodes:budget,checkCapacity:()=>true,
   reviewLeaf:node=>node.taskId===f.rows[visited++].taskId});
  assert.equal(visited,f.rows.length);
  assert.equal(checked.analyzed,10000);assert.equal(checked.incomplete,1);
  assert.equal(checked.outcomeSha256,hash(f.rows.map(row=>JSON.stringify([row.taskId,row.state,row.result.summary])+'\n').join('')));
  await assert.rejects(s.verifyCoverage(result.rootId,{maxNodes:budget-1,checkCapacity:()=>true}),/Coverage review paused/);
 }finally{s.close();}
});

test('coverage refuses a hash-consistent false intermediate count even when root and leaf count agree',async t=>{
 const f=fixture(t,9),s=new HcieReductionStore(f.db,f.options);
 try{
  const result=finish(s,f.queue),db=new DatabaseSync(f.db);
  let forgedRoot;
  try{
   // Rehash a corrupted group and every ancestor; a verifier checking
   // only leaf and root totals would accept this new digest graph.
   const rows=db.prepare('SELECT level,position,id,body FROM reduce_nodes ORDER BY level,position').all();
   const replacements=new Map();
   for(const row of rows.filter(row=>row.level>0)){
    const body=JSON.parse(row.body);
    if(row.level===1&&row.position===0){body.analyzed=999;body.incomplete=17;}
    else body.children=body.children.map(id=>replacements.get(id)??id);
    const encoded=JSON.stringify(body),id=hash(encoded);
    if(id!==row.id){db.prepare('UPDATE reduce_nodes SET id=?,body=? WHERE level=? AND position=?').run(id,encoded,row.level,row.position);replacements.set(row.id,id);}
   }
   forgedRoot=replacements.get(result.rootId);
   assert.ok(forgedRoot);
   db.prepare('UPDATE reduce_meta SET root=? WHERE id=1').run(forgedRoot);
  }finally{db.close();}
  await assert.rejects(s.verifyCoverage(forgedRoot,{maxNodes:100,checkCapacity:()=>true}),/group count mismatch/);
 }finally{s.close();}
});

test('coverage rejects orphan coordinates and concurrent changes to its SQLite read snapshot',async t=>{
 const f=fixture(t,9),s=new HcieReductionStore(f.db,f.options);
 try{
  const result=finish(s,f.queue),db=new DatabaseSync(f.db);
  try{
   db.prepare('INSERT INTO reduce_nodes(level,position,id,body) VALUES(?,?,?,?)').run(0,100,hash('{}'),'{}');
   await assert.rejects(s.verifyCoverage(result.rootId,{checkCapacity:()=>true}),/coordinate coverage mismatch/);
   db.prepare('DELETE FROM reduce_nodes WHERE level=0 AND position=100').run();
   let changed=false;
   await assert.rejects(s.verifyCoverage(result.rootId,{checkCapacity:()=>true,reviewLeaf:()=>{
    if(!changed){changed=true;db.prepare("UPDATE reduce_nodes SET body='{}' WHERE level=0 AND position=5").run();}
    return true;
   }}),/changed during coverage review/);
   assert.equal(changed,true);
   await assert.rejects(s.verifyCoverage(result.rootId,{checkCapacity:()=>true}),/integrity mismatch/);
  }finally{db.close();}
 }finally{s.close();}
});
