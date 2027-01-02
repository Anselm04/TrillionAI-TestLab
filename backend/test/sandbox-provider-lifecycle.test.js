import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {ApiResources} from '../src/api-resources.js';
import {openSandboxProviderLifecycle,sandboxProviderLifecyclePayload} from '../src/sandbox-provider-lifecycle.js';
import {reconcileInactiveExecutionCredits} from '../src/execution-credit-reconciliation.js';
import {providerCreditStatementPayload} from '../src/provider-credit-statement.js';
const collector=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
const scope={sandboxId:'sandbox:fixture',provider:'sandbox:provider',tenantId:'sandbox:tenant'};
const hash=x=>createHash('sha256').update(x).digest('hex');
const base={schemaVersion:1,mode:'DISPOSABLE_SANDBOX',...scope,receiptSha256:hash('synthetic-receipt')};
const entitlement=(generation,eventId='ent-'+generation)=>({eventId,generation,expires:2_000_000_000_000+generation,spendLimit:1_000_000_000_000,simultaneous:1});
const credit=(eventId,units)=>({eventId,units});
const renewal=(tx,generation,units)=>({...base,transactionId:tx,kind:'RENEWAL',entitlement:entitlement(generation),credit:credit('credit-'+generation,units)});
const signed=body=>({body,collectorSignature:sign(null,sandboxProviderLifecyclePayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,sandboxProviderLifecyclePayload(body),reviewer.privateKey).toString('base64')});
async function setup(t){
 const root=await mkdtemp(join(tmpdir(),'testlab-provider-sandbox-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const path=join(root,'sandbox.sqlite');
 const options={path,workspaceRoot,...scope,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey};
 return {path,workspaceRoot,options,root};
}
test('actual sandbox credit ledger commits paired renewal, plan and topup atomically and reconciles reviewed statement after reopen',async t=>{
 const f=await setup(t),a=renewal('renewal-1',1,100),b={...base,transactionId:'plan-2',kind:'PLAN_CHANGE',entitlement:entitlement(2)},c={...base,transactionId:'topup',kind:'TOPUP',credit:credit('topup-credit',30)};
 let db=await openSandboxProviderLifecycle(f.options);
 try{
  assert.equal(db.apply(signed(a)).status,'ATOMICALLY_RECORDED');
  assert.equal(db.apply(signed(a)).status,'IDEMPOTENT');
  assert.equal(db.apply(signed(b)).status,'ATOMICALLY_RECORDED');
  assert.equal(db.apply(signed(c)).status,'ATOMICALLY_RECORDED');
  assert.equal(db.usage().balance,130);assert.equal(db.usage().expiresAt,b.entitlement.expires);
  assert.deepEqual(db.audit(),{status:'ATOMIC_JOURNAL_MATCHED',transactions:3,events:4,sandboxOnly:true,paymentExecuted:false,liveEntitlementGranted:false,settlementAuthorized:false,deploymentAuthorized:false});
  db.close();db=await openSandboxProviderLifecycle(f.options);
  assert.equal(db.apply(signed(a)).status,'IDEMPOTENT');assert.equal(db.usage().balance,130);
  assert.throws(()=>db.apply(signed({...a,credit:credit('credit-1',101)})),/conflicting/i);
  assert.throws(()=>db.apply(signed({...c,transactionId:'reused'})),/reused/i);
 }finally{db.close();}
 const local=await reconcileInactiveExecutionCredits({database:f.path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId});
 assert.equal(local.status,'MATCHED');
 const body={schemaVersion:2,provider:scope.provider,tenantId:scope.tenantId,snapshotSha256:local.snapshotSha256,statementSha256:hash('sandbox-statement'),
  entries:[a,b,c].map(({kind,transactionId,credit,entitlement})=>({kind,transactionId,...(credit?{credit}:{}),...(entitlement?{entitlement}:{})}))};
 const evidence={body,expectedProvider:scope.provider,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey,
  collectorSignature:sign(null,providerCreditStatementPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(body),reviewer.privateKey).toString('base64')};
 const reviewed=await reconcileInactiveExecutionCredits({database:f.path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId,providerEvidence:evidence});
 assert.equal(reviewed.status,'MATCHED');assert.equal(reviewed.provider.status,'MATCHED_REVIEWED_NORMALIZED_STATEMENT');
 assert.equal(reviewed.provider.transactionPairing,'MATCHED_ATOMIC_SANDBOX_JOURNAL');
 const wrong=structuredClone(body);wrong.entries[0].transactionId='unrecorded-renewal';
 const swapped=await reconcileInactiveExecutionCredits({database:f.path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId,providerEvidence:{...evidence,body:wrong,collectorSignature:sign(null,providerCreditStatementPayload(wrong),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(wrong),reviewer.privateKey).toString('base64')}});
 assert.equal(swapped.provider.status,'MATCHED_REVIEWED_NORMALIZED_STATEMENT');
 assert.equal(swapped.status,'MISMATCH');assert.ok(swapped.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
});
test('failed second half rolls back entitlement, credit, event and transaction identity across restart',async t=>{
 const f=await setup(t);let db=await openSandboxProviderLifecycle(f.options);
 const initial=renewal('initial',1,1_000_000_000_000),failed=renewal('failed',2,1);
 try{
  db.apply(signed(initial));assert.throws(()=>db.apply(signed(failed)),/limit exceeded/);
  assert.equal(db.usage().expiresAt,initial.entitlement.expires);assert.equal(db.usage().balance,initial.credit.units);
  assert.equal(db.audit().transactions,1);assert.equal(db.audit().events,2);
  db.close();db=await openSandboxProviderLifecycle(f.options);
  const plan={...base,transactionId:'valid-plan',kind:'PLAN_CHANGE',entitlement:failed.entitlement};
  assert.equal(db.apply(signed(plan)).status,'ATOMICALLY_RECORDED');
  assert.equal(db.usage().expiresAt,failed.entitlement.expires);assert.equal(db.audit().transactions,2);
 }finally{db.close();}
 const raw=new DatabaseSync(f.path,{readOnly:true});
 try{
  assert.equal(raw.prepare("SELECT count(*) count FROM api_provider_sandbox_transactions WHERE transaction_id='failed'").get().count,0);
  assert.equal(raw.prepare("SELECT count(*) count FROM api_credit_events WHERE id='credit-2'").get().count,0);
 }finally{raw.close();}
});
test('two independently opened sandbox handles cannot double apply a reviewed receipt',async t=>{
 const f=await setup(t),first=await openSandboxProviderLifecycle(f.options),second=await openSandboxProviderLifecycle(f.options);
 try{
  const receipt=signed(renewal('duplicate',1,50));
  assert.equal(first.apply(receipt).status,'ATOMICALLY_RECORDED');
  assert.equal(second.apply(receipt).status,'IDEMPOTENT');assert.equal(first.usage().balance,50);assert.equal(second.audit().transactions,1);
 }finally{second.close();first.close();}
});
test('wrong signer, scope, ordinary API database and modified historical journal fail closed',async t=>{
 const f=await setup(t),normalPath=join(f.root,'ordinary.sqlite');await writeFile(normalPath,'',{mode:0o600});
 const ordinary=new ApiResources(normalPath);ordinary.close();
 await assert.rejects(openSandboxProviderLifecycle({...f.options,path:normalPath}),/not the enrolled/i);
 const normal=new DatabaseSync(normalPath,{readOnly:true});try{assert.equal(normal.prepare("SELECT count(*) count FROM sqlite_schema WHERE name='api_provider_sandbox_enrollment'").get().count,0);}finally{normal.close();}
 let db=await openSandboxProviderLifecycle(f.options);
 const a=renewal('first',1,100);
 try{
  assert.throws(()=>db.apply({...signed(a),reviewerSignature:signed(a).collectorSignature}),/signature/i);
  assert.throws(()=>db.apply(signed({...a,tenantId:'sandbox:other'})),/scope/i);
  assert.throws(()=>sandboxProviderLifecyclePayload({...a,mode:'LIVE'}),/invalid/i);
  db.apply(signed(a));
 }finally{db.close();}
 const foreign=generateKeyPairSync('ed25519');await assert.rejects(openSandboxProviderLifecycle({...f.options,reviewerKey:foreign.publicKey}),/enrolled/i);
 const raw=new DatabaseSync(f.path);try{raw.prepare("UPDATE api_credit_events SET contents=? WHERE id='credit-1'").run(JSON.stringify({kind:'CREDIT',units:101}));}finally{raw.close();}
 db=await openSandboxProviderLifecycle(f.options);
 try{assert.throws(()=>db.audit(),/ledger mismatch/i);assert.throws(()=>db.apply(signed(a)),/ledger mismatch/i);}finally{db.close();}
});

test('two separate processes delivering the same signed renewal produce exactly one atomic credit',async t=>{
 const f=await setup(t),db=await openSandboxProviderLifecycle(f.options);db.close();
 const receipt=signed(renewal('concurrent',1,70));
 const publicOptions={...f.options,collectorKey:collector.publicKey.export({type:'spki',format:'pem'}),reviewerKey:reviewer.publicKey.export({type:'spki',format:'pem'})};
 const moduleUrl=new URL('../src/sandbox-provider-lifecycle.js',import.meta.url).href;
 const script=`import {createPublicKey} from 'node:crypto';
 import {openSandboxProviderLifecycle} from ${JSON.stringify(moduleUrl)};
 const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);
 const {options,receipt}=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 const db=await openSandboxProviderLifecycle({...options,collectorKey:createPublicKey(options.collectorKey),reviewerKey:createPublicKey(options.reviewerKey)});
 try{process.stdout.write(JSON.stringify(db.apply(receipt)));}finally{db.close();}`;
 function worker(){return new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,['--input-type=module','-e',script],{stdio:['pipe','pipe','pipe'],timeout:15000});
  let out='',err='';child.stdout.on('data',x=>out+=x);child.stderr.on('data',x=>err+=x);
  child.on('error',reject);child.stdin.on('error',reject);child.on('close',code=>{if(code!==0)reject(Error(err));else resolve(JSON.parse(out));});
  child.stdin.end(JSON.stringify({options:publicOptions,receipt}));
 });}
 const results=await Promise.all([worker(),worker()]);
 assert.deepEqual(results.map(x=>x.status).sort(),['ATOMICALLY_RECORDED','IDEMPOTENT']);
 const reopened=await openSandboxProviderLifecycle(f.options);
 try{assert.equal(reopened.usage().balance,70);assert.equal(reopened.audit().events,2);}finally{reopened.close();}
});
