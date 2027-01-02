import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,rm,chmod} from 'node:fs/promises';
import {readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {reconcileInactiveExecutionCredits} from '../src/execution-credit-reconciliation.js';
import {normalizeFormalModel,checkReachability} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const revisionSha256=hash(JSON.stringify(['execution-credit-reconciliation.js','execution-credits.js','api-resources.js'].map(file=>[file,hash(readFileSync(new URL('../src/'+file,import.meta.url)))])));
const cases={
 valid:{mode:true,credit:true,owner:true,reservation:true,jobState:true,counters:true},
 missingCredit:{mode:true,credit:false,owner:true,reservation:true,jobState:false,counters:true},
 wrongOwner:{mode:true,credit:true,owner:false,reservation:true,jobState:true,counters:true},
 wrongReservation:{mode:true,credit:true,owner:true,reservation:false,jobState:true,counters:true},
 releasedReservation:{mode:true,credit:true,owner:true,reservation:false,jobState:true,counters:true},
 wrongCreditState:{mode:true,credit:true,owner:true,reservation:true,jobState:false,counters:true},
 wrongCounter:{mode:true,credit:true,owner:true,reservation:true,jobState:true,counters:false},
 missingMode:{mode:false,credit:true,owner:true,reservation:true,jobState:true,counters:true},
};
const variables=['inspected','accepted','mode','credit','owner','reservation','jobState','counters'];
const and=(...xs)=>xs.reduce((a,b)=>['and',a,b]),not=x=>['not',x];
function model(mutation){
 return {version:1,id:'restored-active-credit-admission',revisionSha256,requirements:['FV-03','FV-06','TL-VM-CREDITS'],steps:2,variables,
  initial:and(...variables.map(not)),invariant:['equals','accepted',and('inspected','mode','credit','owner','reservation','jobState','counters')],
  actions:Object.entries(cases).map(([id,condition])=>({id,when:not('inspected'),set:{inspected:true,accepted:id==='valid'||id===mutation,...condition}}))};
}
const blank=Object.fromEntries(variables.map(v=>[v,false]));
async function observation(root,id){
 const folder=join(root,id);await mkdir(folder,{mode:0o700});const workspaceRoot=join(folder,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const path=join(folder,'api.sqlite'),tenantId='fixture-a',api=new ApiResources(path);
 try{
  api.configureExecutionCredits(true);api.applyExecutionCreditEvent({id:'entitlement',tenant:tenantId,kind:'ENTITLEMENT',generation:1,expires:Date.now()+60000,simultaneous:1,spendLimit:maximumGuestMilliseconds});
  api.applyExecutionCreditEvent({id:'credit',tenant:tenantId,kind:'CREDIT',units:maximumGuestMilliseconds});
  api.bindExecution({jobId:'fixture-job',tenant:tenantId,expiresAt:Date.now()+30000,authority:{tenantId,userId:'fixture',aal2:true},credit:{requestId:'fixture',project:'fixture-project',revision:revisionSha256}});
 }finally{api.close();}
 const db=new DatabaseSync(path);
 try{
  if(id==='missingCredit')db.exec("DELETE FROM api_credit_jobs; UPDATE api_credit_accounts SET held=0");
  if(id==='wrongOwner')db.exec("UPDATE api_ownership SET tenant='fixture-b' WHERE kind='execution'");
  if(id==='wrongReservation')db.exec("UPDATE api_run_reservations SET tenant='fixture-b'");
  if(id==='releasedReservation')db.exec("UPDATE api_run_reservations SET state='COMPLETE'");
  if(id==='wrongCreditState')db.exec("UPDATE api_credit_jobs SET state='RECONCILIATION'");
  if(id==='missingMode')db.exec('DELETE FROM api_credit_mode');
  if(id==='wrongCounter')db.exec("UPDATE api_credit_accounts SET balance=balance-1");
  const row=db.prepare(`SELECT j.state job,c.state creditState,c.tenant creditTenant,o.tenant owner,r.tenant reservationTenant,r.state reservationState
   FROM api_execution_jobs j LEFT JOIN api_credit_jobs c ON c.job_id=j.job_id
   LEFT JOIN api_ownership o ON o.kind='execution' AND o.id=j.job_id LEFT JOIN api_run_reservations r ON r.id=j.reservation_id`).get();
  const account=db.prepare('SELECT held,balance,spent FROM api_credit_accounts WHERE tenant=?').get(tenantId);
  const c=db.prepare("SELECT coalesce(sum(reserved),0) held FROM api_credit_jobs WHERE tenant=? AND state IN ('HELD','RECONCILIATION')").get(tenantId);
  const state={inspected:true,accepted:false,mode:Boolean(db.prepare('SELECT 1 FROM api_credit_mode WHERE id=1').get()),credit:row.creditTenant===tenantId,owner:row.owner===tenantId,reservation:row.reservationTenant===tenantId&&row.reservationState==='RESERVED',
   jobState:row.job==='PENDING'&&row.creditState==='HELD',counters:account.held===c.held&&account.balance===maximumGuestMilliseconds&&account.spent===0};
  db.close();await chmod(path,0o600);
  const report=await reconcileInactiveExecutionCredits({database:path,workspaceRoot,tenantId});
  assert.equal(report.settlementAuthorized,false);
  return {...state,accepted:report.status==='MATCHED'};
 }catch(e){try{db.close();}catch{}throw e;}
}
test('actual restored credit admission observations match finite policy and fault mutations',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-formal-restored-credit-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const states=new Map();
 for(const id of Object.keys(cases)){const observed=await observation(root,id);assert.deepEqual(observed,{inspected:true,accepted:id==='valid',...cases[id]});states.set(id,observed);}
 const projection={id:'restored-active-credit-binding',definitionSha256:hash(JSON.stringify([revisionSha256,hash(readFileSync(new URL(import.meta.url)))])),maxTransitions:64,
  async observe({trace,action,revisionSha256:revision}){assert.equal(revision,revisionSha256);const current=trace.length===1?blank:states.get(trace.at(-1).action);assert.deepEqual(current,trace.at(-1).state);
   return {before:current,enabled:!current.inspected,state:current.inspected?current:states.get(action)};}};
 const checked=await checkFormalTransitionWitnesses(normalizeFormalModel(model()),projection);
 assert.equal(checked.checked?.status,'FIXED_POINT',JSON.stringify(checked));assert.equal(checked.implementation.transitionsChecked,64);
 for(const mutation of ['missingCredit','wrongReservation','wrongCreditState','wrongCounter','missingMode']){
  assert.equal(checkReachability(normalizeFormalModel(model(mutation))).status,'COUNTEREXAMPLE');
  assert.equal((await checkFormalTransitionWitnesses(normalizeFormalModel(model(mutation)),projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');
 }
 for(const config of [{kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}])if(config.library){
  const proof=await createRegisteredFormalVerifier(config,projection).evaluate(model());assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.equal(proof.implementation.transitionsChecked,64);
  for(const mutation of ['missingCredit','wrongReservation','wrongCreditState','wrongCounter','missingMode'])assert.equal((await createRegisteredFormalVerifier(config).evaluate(model(mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
 }
});
