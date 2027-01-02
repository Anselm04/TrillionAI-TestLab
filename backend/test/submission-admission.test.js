import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {stageSubmission} from '../src/submission-staging.js';
import {createHash} from 'node:crypto';
const payload=Buffer.from('abc');
const entries=[{path:'src/a.js',type:'file',bytes:payload.length,sha256:createHash('sha256').update(payload).digest('hex')}];
const policy={tenantBytes:6,globalBytes:9,tenantCount:2,globalCount:3};
async function fixture(t){
 const root=await realpath(await mkdtemp(join(tmpdir(),'submission-admission-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 return {root,path:join(root,'admission.sqlite')};
}
test('reservation budgets persist across connections and interrupted uploads',async t=>{
 const {path}=await fixture(t);
 let a=new SubmissionAdmission(path,policy),b=new SubmissionAdmission(path,policy);
 try{
  const first=a.reserve({tenantId:'a',entries});
  b.markUncertain('a',first.id);
  b.reserve({tenantId:'a',entries});
  assert.throws(()=>a.reserve({tenantId:'a',entries}),/budget exceeded/);
  a.reserve({tenantId:'b',entries});
  assert.throws(()=>b.reserve({tenantId:'c',entries}),/budget exceeded/);
  assert.equal(b.get('b',first.id),null);
  assert.equal(a.get('a',first.id).state,'UNCERTAIN');
 }finally{a.close();b.close();}
 a=new SubmissionAdmission(path,policy);
 try{assert.throws(()=>a.reserve({tenantId:'c',entries}),/budget exceeded/);}finally{a.close();}
 assert.throws(()=>new SubmissionAdmission(path,{...policy,globalBytes:12}),/policy mismatch/);
});
test('completion binds exact verified staging result to original tenant reservation',async t=>{
 const {path,root}=await fixture(t);
 const a=new SubmissionAdmission(path,policy);
 try{
  const reservation=a.reserve({tenantId:'a',entries});
  const result=await stageSubmission({root,tenantId:'a',entries,readChunks:async function*(){yield payload;}});
  assert.throws(()=>a.complete('b',reservation.id,{...result,tenantId:'b'}),/reservation mismatch/);
  assert.throws(()=>a.complete('a',reservation.id,{...result,totalBytes:2}),/reservation mismatch/);
  assert.throws(()=>a.complete('a',reservation.id,{...result,revisionSha256:'f'.repeat(64)}),/reservation mismatch/);
  const complete=a.complete('a',reservation.id,result);
  assert.equal(complete.state,'STAGED');
  assert.equal(complete.stagedId,result.id);
  assert.equal(a.get('b',reservation.id),null);
  assert.throws(()=>a.complete('a',reservation.id,result),/reservation mismatch/);
 }finally{a.close();}
});

test('torn or coherently overbudget submission reservation tuples cannot create capacity or stage unconfirmed work',async t=>{
 const {DatabaseSync}=await import('node:sqlite'),{path,root}=await fixture(t);
 const a=new SubmissionAdmission(path,policy);t.after(()=>a.close());
 const first=a.reserve({tenantId:'a',entries}),foreign=a.reserve({tenantId:'b',entries}),db=new DatabaseSync(path);t.after(()=>db.close());
 const result=await stageSubmission({root,tenantId:'a',entries,readChunks:async function*(){yield payload;}});
 assert.throws(()=>a.complete('a',first.id,{...result,submissionKey:'f'.repeat(64)}),/reservation mismatch/);
 db.prepare('UPDATE submissions SET bytes=0 WHERE id=?').run(foreign.id);
 assert.throws(()=>a.reserve({tenantId:'c',entries}),/accounting mismatch/);
 assert.throws(()=>a.get('a',first.id),/accounting mismatch/);
 assert.throws(()=>a.complete('a',first.id,result),/accounting mismatch/);
 assert.equal(db.prepare('SELECT COUNT(*) AS n FROM submissions').get().n,2);
 db.prepare('UPDATE submissions SET bytes=3 WHERE id=?').run(foreign.id);
 for(const table of ['submissions','submission_reservation_custody'])db.prepare('UPDATE '+table+' SET bytes=8 WHERE id=?').run(foreign.id);
 assert.throws(()=>a.reserve({tenantId:'c',entries}),/accounting mismatch/);
 for(const table of ['submissions','submission_reservation_custody'])db.prepare('UPDATE '+table+' SET bytes=3 WHERE id=?').run(foreign.id);
 assert.equal(a.complete('a',first.id,result).state,'STAGED');
 const state=db.prepare('SELECT state,staged_id FROM submission_reservation_custody WHERE id=?').get(first.id);
 assert.equal(state.state,'STAGED');assert.equal(state.staged_id,result.id);
 db.prepare('DELETE FROM submissions WHERE id=?').run(foreign.id);
 assert.throws(()=>a.reserve({tenantId:'c',entries}),/accounting mismatch/);
 assert.equal(db.prepare('SELECT COUNT(*) AS n FROM submission_reservation_custody').get().n,2);
});
test('legacy reservations without original custody remain held and missing policy is not silently recreated',async t=>{
 const {DatabaseSync}=await import('node:sqlite'),{path}=await fixture(t);
 let a=new SubmissionAdmission(path,policy);const one=a.reserve({tenantId:'a',entries});a.close();
 const db=new DatabaseSync(path);db.exec('DROP TABLE submission_reservation_custody');db.close();
 a=new SubmissionAdmission(path,policy);
 try{assert.throws(()=>a.reserve({tenantId:'b',entries}),/accounting mismatch/);assert.throws(()=>a.get('a',one.id),/accounting mismatch/);}finally{a.close();}
 const observed=new DatabaseSync(path);assert.equal(observed.prepare('SELECT bytes FROM submissions').get().bytes,3);assert.equal(observed.prepare('SELECT COUNT(*) AS n FROM submission_reservation_custody').get().n,0);
 observed.exec('DELETE FROM submission_policy');observed.close();
 assert.throws(()=>new SubmissionAdmission(path,policy),/policy mismatch/);
});
