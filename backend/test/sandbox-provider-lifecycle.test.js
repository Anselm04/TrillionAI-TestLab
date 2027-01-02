import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash,randomBytes} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {mkdir,mkdtemp,rm,writeFile,readFile,copyFile,chmod} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {ApiResources} from '../src/api-resources.js';
import {openSandboxProviderLifecycle,sandboxProviderLifecyclePayload,sandboxCurrentCheckpointPayload} from '../src/sandbox-provider-lifecycle.js';
import {reconcileInactiveExecutionCredits} from '../src/execution-credit-reconciliation.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';
import {createProtectedBackup,restoreProtectedBackup,verifyBackupStoreDigests} from '../src/protected-backup.js';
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
 assert.equal(local.status,'MATCHED');assert.equal(local.sandboxTransactionEvidence.status,'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED');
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
test('atomic sandbox reconciliation refuses a credit-only downgrade and missing enrollment even with independently signed exact snapshot statements',async t=>{
 const f=await setup(t),a=renewal('renewal',1,100);const db=await openSandboxProviderLifecycle(f.options);
 try{db.apply(signed(a));}finally{db.close();}
 const input={database:f.path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId};
 const evidence=body=>({body,expectedProvider:scope.provider,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey,
  collectorSignature:sign(null,providerCreditStatementPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(body),reviewer.privateKey).toString('base64')});
 let local=await reconcileInactiveExecutionCredits(input);
 const body={schemaVersion:1,provider:scope.provider,tenantId:scope.tenantId,snapshotSha256:local.snapshotSha256,statementSha256:hash('credit-only'),
  entries:[{transactionId:a.transactionId,eventId:a.credit.eventId,units:a.credit.units}]};
 const downgraded=await reconcileInactiveExecutionCredits({...input,providerEvidence:evidence(body)});
 assert.equal(downgraded.status,'MISMATCH');assert.ok(downgraded.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
 const raw=new DatabaseSync(f.path);try{raw.exec('DROP TABLE api_provider_sandbox_enrollment');}finally{raw.close();}
 local=await reconcileInactiveExecutionCredits(input);assert.equal(local.status,'MISMATCH');
 const full={...body,schemaVersion:2,snapshotSha256:local.snapshotSha256,entries:[{transactionId:a.transactionId,kind:a.kind,credit:a.credit,entitlement:a.entitlement}]};
 const orphan=await reconcileInactiveExecutionCredits({...input,providerEvidence:evidence(full)});
 assert.equal(orphan.status,'MISMATCH');assert.ok(orphan.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
 const stripped=new DatabaseSync(f.path);try{stripped.exec('DROP TABLE api_provider_sandbox_transactions; DROP TABLE api_provider_sandbox_events');}finally{stripped.close();}
 const absent=await reconcileInactiveExecutionCredits(input);assert.equal(absent.status,'MISMATCH');
 const resigned=await reconcileInactiveExecutionCredits({...input,providerEvidence:evidence({...full,snapshotSha256:absent.snapshotSha256})});
 assert.equal(resigned.status,'MISMATCH');assert.ok(resigned.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
});

test('independent encrypted sandbox restores preserve the atomic provider journal and refuse signed evidence for altered snapshots',async t=>{
 const f=await setup(t),a=renewal('renewal',1,100),topup={...base,transactionId:'topup',kind:'TOPUP',credit:credit('topup-credit',25)};
 const db=await openSandboxProviderLifecycle(f.options);try{db.apply(signed(a));db.apply(signed(topup));}finally{db.close();}
 const backupSigner=generateKeyPairSync('ed25519'),encryptionKey=randomBytes(32),name='state/sandbox.sqlite';
 const backup=await createProtectedBackup({databases:[{name,path:f.path}],backupRoot:join(f.root,'backups'),encryptionKey,signingKey:backupSigner.privateKey,maxBytes:2*1024*1024,maxFileBytes:1024*1024});
 const settings={backupPath:backup.path,restoreRoot:join(f.root,'restores'),encryptionKey,signerPublicKey:backupSigner.publicKey,expectedManifestSha256:backup.manifestSha256};
 const restored=await Promise.all([restoreProtectedBackup(settings),restoreProtectedBackup(settings)]);
 const paths=restored.map(r=>join(r.path,name));assert.notEqual(paths[0],paths[1]);
 const input=database=>({database,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId});
 const inventories=await Promise.all(paths.map(p=>reconcileInactiveExecutionCredits(input(p))));
 assert.deepEqual(inventories[0],inventories[1]);assert.equal(inventories[0].status,'MATCHED');assert.equal(inventories[0].sandboxTransactionEvidence.status,'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED');
 const retention=await inventoryAccountRetention({tenantId:scope.tenantId,subjectId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',workspaceRoot:f.workspaceRoot,stores:{api:paths[0]}});
 assert.equal(retention.stores.api.creditReconciliation.sandboxTransactionEvidence.status,'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED');assert.equal(retention.deletionAuthorized,false);
 const binding=storeSha256=>verifyBackupStoreDigests({...settings,storeNames:{api:name},storeDigests:{api:storeSha256}});
 assert.equal((await binding(inventories[0].snapshotSha256)).status,'AUTHENTICATED_BACKUP_INDEX_MATCH');
 const body={schemaVersion:2,tenantId:scope.tenantId,provider:scope.provider,snapshotSha256:inventories[0].snapshotSha256,statementSha256:hash('restored-independent-statement'),entries:[a,topup].map(({transactionId,kind,credit,entitlement})=>({transactionId,kind,credit,...(entitlement?{entitlement}:{})}))};
 const evidence=b=>({body:b,expectedProvider:scope.provider,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey,collectorSignature:sign(null,providerCreditStatementPayload(b),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(b),reviewer.privateKey).toString('base64')});
 for(const path of paths){
  const before=hash(await readFile(path)),result=await reconcileInactiveExecutionCredits({...input(path),providerEvidence:evidence(body)});
  assert.equal(result.status,'MATCHED');assert.equal(result.provider.transactionPairing,'MATCHED_ATOMIC_SANDBOX_JOURNAL');
  assert.equal(result.provider.sandboxTransactionEvidence.settlementAuthorized,false);assert.equal(hash(await readFile(path)),before);
 }
 // Change only the retained transaction pairing, not the credit counters.
 const raw=new DatabaseSync(paths[1]);try{raw.prepare("UPDATE api_provider_sandbox_events SET transaction_id=? WHERE event_id=?").run('topup',a.credit.eventId);}finally{raw.close();}
 const drift=await reconcileInactiveExecutionCredits(input(paths[1]));assert.equal(drift.status,'MISMATCH');assert.ok(drift.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
 await assert.rejects(binding(drift.snapshotSha256),/does not match pinned backup/);
 await assert.rejects(reconcileInactiveExecutionCredits({...input(paths[1]),providerEvidence:evidence(body)}),/scope does not match/);
 const rematched=await reconcileInactiveExecutionCredits({...input(paths[1]),providerEvidence:evidence({...body,snapshotSha256:drift.snapshotSha256})});
 assert.equal(rematched.status,'MISMATCH');assert.ok(rematched.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
 assert.equal((await reconcileInactiveExecutionCredits({...input(paths[0]),providerEvidence:evidence(body)})).status,'MATCHED');
});

test('inactive sandbox restoration detects structural corruption before provider keys are supplied',async t=>{
 const f=await setup(t),a=renewal('restore-validation',1,100);
 const db=await openSandboxProviderLifecycle(f.options);try{db.apply(signed(a));}finally{db.close();}
 const input={database:f.path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId};
 assert.equal((await reconcileInactiveExecutionCredits(input)).sandboxTransactionEvidence.status,'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED');
 const raw=new DatabaseSync(f.path);
 try{raw.prepare('UPDATE api_provider_sandbox_transactions SET digest=? WHERE transaction_id=?').run('b'.repeat(64),a.transactionId);}finally{raw.close();}
 const result=await reconcileInactiveExecutionCredits(input);assert.equal(result.status,'MISMATCH');assert.ok(result.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
 // Even a matching stored digest cannot establish external authenticity.
 const digest=hash(sandboxProviderLifecyclePayload(a));const repaired=new DatabaseSync(f.path);
 try{repaired.prepare('UPDATE api_provider_sandbox_transactions SET digest=?,collector_signature=? WHERE transaction_id=?').run(digest,'invalid',a.transactionId);}finally{repaired.close();}
 assert.equal((await reconcileInactiveExecutionCredits(input)).status,'MISMATCH');
 const syntactic=new DatabaseSync(f.path);
 try{syntactic.prepare('UPDATE api_provider_sandbox_transactions SET collector_signature=? WHERE transaction_id=?').run(Buffer.alloc(64).toString('base64'),a.transactionId);}finally{syntactic.close();}
 const reviewRequired=await reconcileInactiveExecutionCredits(input);
 assert.equal(reviewRequired.status,'MATCHED');assert.equal(reviewRequired.sandboxTransactionEvidence.status,'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED');assert.equal(reviewRequired.sandboxTransactionEvidence.settlementAuthorized,false);
});

test('dedicated sandbox rejects ordinary API open without changing journal mode, even with partially stripped enrollment',async t=>{
 const f=await setup(t),s=await openSandboxProviderLifecycle(f.options);try{s.apply(signed(renewal('protect',1,100)));}finally{s.close();}
 const before=hash(await readFile(f.path));assert.throws(()=>new ApiResources(f.path),/dedicated provider sandbox/i);assert.equal(hash(await readFile(f.path)),before);
 const raw=new DatabaseSync(f.path);try{raw.exec('DROP TABLE api_provider_sandbox_enrollment; DROP TABLE api_provider_sandbox_transactions; DROP TABLE api_provider_sandbox_events');}finally{raw.close();}
 const stripped=hash(await readFile(f.path));assert.throws(()=>new ApiResources(f.path),/dedicated provider sandbox/i);assert.equal(hash(await readFile(f.path)),stripped);
 const check=new DatabaseSync(f.path,{readOnly:true});try{assert.equal(check.prepare('PRAGMA journal_mode').get().journal_mode,'delete');}finally{check.close();}
});

for(const [name,mutate] of [
 ['prior unrelated transaction link',db=>db.prepare("UPDATE api_provider_sandbox_events SET transaction_id='wrong' WHERE event_id='credit-1'").run()],
 ['forged balance',db=>db.prepare("UPDATE api_credit_accounts SET balance=balance+1").run()],
 ['forged entitlement',db=>db.prepare("UPDATE api_credit_accounts SET generation=1 WHERE generation=2").run()],
 ['missing irreversible mode',db=>db.exec('DELETE FROM api_credit_mode')],
 ['unbound refund event',db=>db.prepare('INSERT INTO api_credit_events VALUES(?,?,?)').run('unbound-refund',scope.tenantId,JSON.stringify({kind:'REFUND',jobId:'missing',units:1}))],
 ['ordinary ownership',db=>db.prepare('INSERT INTO api_ownership VALUES(?,?,?)').run('run','ordinary',scope.tenantId)]
])test('sandbox online audit, usage and new transaction refuse '+name+' while preserving exact corrupted state',async t=>{
 const f=await setup(t),s=await openSandboxProviderLifecycle(f.options);try{
  s.apply(signed(renewal('one',1,100)));s.apply(signed(renewal('two',2,20)));
  const raw=new DatabaseSync(f.path);try{mutate(raw);}finally{raw.close();}
  const before=hash(await readFile(f.path));
  const extra={...base,transactionId:'new-topup',kind:'TOPUP',credit:credit('new-credit',10)};
  assert.throws(()=>s.usage());assert.throws(()=>s.audit());assert.throws(()=>s.apply(signed(extra)));
  assert.equal(hash(await readFile(f.path)),before);
  const verify=new DatabaseSync(f.path,{readOnly:true});try{assert.equal(verify.prepare("SELECT count(*) count FROM api_provider_sandbox_transactions WHERE transaction_id='new-topup'").get().count,0);}finally{verify.close();}
 }finally{s.close();}
});

test('ordinary API rejects synthetic provider tenant credit events before writing',async t=>{
 const f=await setup(t),normal=join(f.root,'ordinary.sqlite'),db=new ApiResources(normal);
 try{
  db.configureExecutionCredits(true);
  assert.throws(()=>db.applyExecutionCreditEvent({id:'fake',tenant:scope.tenantId,kind:'ENTITLEMENT',generation:1,expires:100,spendLimit:100,simultaneous:1}),/reserved disposable/i);
  assert.throws(()=>db.executionCreditUsage(scope.tenantId),/reserved disposable/i);
 }finally{db.close();}
 const raw=new DatabaseSync(normal,{readOnly:true});try{assert.equal(raw.prepare('SELECT count(*) count FROM api_credit_accounts').get().count,0);}finally{raw.close();}
});

test('new empty sandbox file retains application identity even after all journal tables are stripped',async t=>{
 const f=await setup(t),s=await openSandboxProviderLifecycle(f.options);s.close();
 const raw=new DatabaseSync(f.path);try{assert.equal(raw.prepare('PRAGMA application_id').get().application_id,0x544c5350);raw.exec('DROP TABLE api_provider_sandbox_enrollment; DROP TABLE api_provider_sandbox_transactions; DROP TABLE api_provider_sandbox_events');}finally{raw.close();}
 assert.throws(()=>new ApiResources(f.path),/dedicated provider sandbox/i);
});

test('separately retained current sandbox checkpoint refuses an older authentic restoration and gates new transaction against exact pre-state',async t=>{
 const f=await setup(t),first=renewal('first',1,100),second={...base,transactionId:'second',kind:'TOPUP',credit:credit('extra-2',20)},third={...base,transactionId:'third',kind:'TOPUP',credit:credit('extra-3',30)};
 const checkpoint=body=>({body,collectorSignature:sign(null,sandboxCurrentCheckpointPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,sandboxCurrentCheckpointPayload(body),reviewer.privateKey).toString('base64')});
 let s=await openSandboxProviderLifecycle(f.options),old,current;
 const oldPath=join(f.root,'older.sqlite');
 try{
  s.apply(signed(first));old=checkpoint(s.checkpoint().body);s.close();
  await copyFile(f.path,oldPath);await chmod(oldPath,0o600);
  s=await openSandboxProviderLifecycle(f.options);
  const next=s.apply(signed(second),{checkpoint:old});assert.equal(next.preStateRollbackQualification,'EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED');assert.equal(next.postStateRollbackQualification,'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED');
  current=checkpoint(next.observedNextCheckpoint);assert.equal(current.body.transactionCount,2);
  assert.equal(s.audit({checkpoint:current}).rollbackQualification,'EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED');
  assert.equal(s.usage(Date.now(),{checkpoint:current}).balance,120);
  assert.throws(()=>s.apply(signed(third),{checkpoint:old}),/checkpoint mismatch/i);
  const changed=structuredClone(current);changed.body.historySha256='b'.repeat(64);assert.throws(()=>s.audit({checkpoint:changed}),/signature/i);
 }finally{s.close();}
 const older=await openSandboxProviderLifecycle({...f.options,path:oldPath});
 try{
  assert.equal(older.audit().status,'ATOMIC_JOURNAL_MATCHED'); // locally authentic, but not current
  assert.equal(older.audit({checkpoint:old}).rollbackQualification,'EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED');
  const bytes=hash(await readFile(oldPath));
  assert.throws(()=>older.audit({checkpoint:current}),/checkpoint mismatch/i);
  assert.throws(()=>older.usage(Date.now(),{checkpoint:current}),/checkpoint mismatch/i);
  assert.throws(()=>older.apply(signed(third),{checkpoint:current}),/checkpoint mismatch/i);
  assert.equal(hash(await readFile(oldPath)),bytes);
 }finally{older.close();}
 const reviewed=async(path,events,anchor)=>{
  const input={database:path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId},local=await reconcileInactiveExecutionCredits(input);
  const body={schemaVersion:2,provider:scope.provider,tenantId:scope.tenantId,snapshotSha256:local.snapshotSha256,statementSha256:hash('synthetic-reviewed-statement'),entries:events.map(({kind,transactionId,credit,entitlement})=>({kind,transactionId,...(credit?{credit}:{}),...(entitlement?{entitlement}:{})}))};
  const providerEvidence={body,expectedProvider:scope.provider,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey,collectorSignature:sign(null,providerCreditStatementPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(body),reviewer.privateKey).toString('base64')};
  return reconcileInactiveExecutionCredits({...input,providerEvidence,sandboxCheckpoint:anchor});
 };
 const latest=await reviewed(f.path,[first,second],current);assert.equal(latest.status,'MATCHED');assert.equal(latest.provider.sandboxTransactionEvidence.rollbackQualification,'EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED');
 const stale=await reviewed(oldPath,[first],current);assert.equal(stale.provider.status,'MATCHED_REVIEWED_NORMALIZED_STATEMENT');assert.equal(stale.status,'MISMATCH');assert.ok(stale.issues.includes('SANDBOX_TRANSACTION_PAIRING_MISMATCH'));
 const staleAnchor=await reviewed(oldPath,[first],old);assert.equal(staleAnchor.status,'MATCHED'); // an older authentic externally supplied anchor cannot prove global freshness
 const unreviewed=await reconcileInactiveExecutionCredits({database:oldPath,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId,sandboxCheckpoint:current});assert.equal(unreviewed.status,'MISMATCH');
 const local=await reconcileInactiveExecutionCredits({database:oldPath,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId});
 const body={schemaVersion:2,provider:scope.provider,tenantId:scope.tenantId,snapshotSha256:local.snapshotSha256,statementSha256:hash('cli-stale-sandbox'),entries:[{kind:first.kind,transactionId:first.transactionId,credit:first.credit,entitlement:first.entitlement}]};
 const providerEvidence={body,expectedProvider:scope.provider,collectorPublicKeyPem:collector.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'}),collectorSignature:sign(null,providerCreditStatementPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(body),reviewer.privateKey).toString('base64')};
 const cfg=join(f.root,'checkpoint-review.json'),cli=new URL('../../scripts/testlab-credit-reconciliation.mjs',import.meta.url);
 for(const [anchor,code] of [[current,1],[old,0]]){
  await writeFile(cfg,JSON.stringify({database:oldPath,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId,providerEvidence,sandboxCheckpoint:anchor}),{mode:0o600});
  const run=spawnSync(process.execPath,[cli.pathname,cfg],{encoding:'utf8',timeout:10000});assert.equal(run.status,code,run.stderr);assert.equal(JSON.parse(run.stdout).status,code?'MISMATCH':'MATCHED');
 }

});

test('current sandbox provider retention requires a valid same-snapshot statement and independent current checkpoint',async t=>{
 const {attestAccountRetentionInventory}=await import('../src/deletion-inventory-binding.js');
 const f=await setup(t),first=renewal('retention-first',1,100),second={...base,transactionId:'retention-next',kind:'TOPUP',credit:credit('retention-topup',20)};
 const checkpoint=body=>({body,collectorSignature:sign(null,sandboxCurrentCheckpointPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,sandboxCurrentCheckpointPayload(body),reviewer.privateKey).toString('base64')});
 let s=await openSandboxProviderLifecycle(f.options),old,current;const oldPath=join(f.root,'retention-older.sqlite');
 try{
  s.apply(signed(first));old=checkpoint(s.checkpoint().body);s.close();await copyFile(f.path,oldPath);await chmod(oldPath,0o600);
  s=await openSandboxProviderLifecycle(f.options);s.apply(signed(second),{checkpoint:old});current=checkpoint(s.checkpoint().body);
 }finally{s.close();}
 const subjectId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',pub=k=>k.export({type:'spki',format:'pem'});
 const options=path=>({workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId,subjectId,stores:{api:path}});
 async function review(path,events,anchor){
  const local=await reconcileInactiveExecutionCredits({database:path,workspaceRoot:f.workspaceRoot,tenantId:scope.tenantId});
  const body={schemaVersion:2,provider:scope.provider,tenantId:scope.tenantId,snapshotSha256:local.snapshotSha256,statementSha256:hash('reviewed-sandbox-retention'),entries:events.map(({kind,transactionId,credit,entitlement})=>({kind,transactionId,...(credit?{credit}:{}),...(entitlement?{entitlement}:{})}))};
  return {providerEvidence:{body,expectedProvider:scope.provider,collectorPublicKeyPem:pub(collector.publicKey),reviewerPublicKeyPem:pub(reviewer.publicKey),collectorSignature:sign(null,providerCreditStatementPayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,providerCreditStatementPayload(body),reviewer.privateKey).toString('base64')},sandboxCheckpoint:anchor};
 }
 const latest=await review(f.path,[first,second],current),stale=await review(oldPath,[first],current),oldReview=await review(oldPath,[first],old);
 const before=await readFile(f.path),olderBefore=await readFile(oldPath);
 const accepted=await inventoryAccountRetention({...options(f.path),sandboxReview:latest});
 assert.equal(accepted.stores.api.creditReconciliation.sandboxCurrentReview.rollbackQualification,'EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED');
 assert.equal(accepted.stores.api.creditReconciliation.sandboxCurrentReview.transactions,2);
 assert.equal(accepted.deletionAuthorized,false);
 assert.doesNotMatch(JSON.stringify(accepted.stores.api.creditReconciliation.sandboxCurrentReview),/retention-first|retention-topup|BEGIN PUBLIC KEY/);
 assert.equal((await inventoryAccountRetention(options(oldPath))).stores.api.creditReconciliation.sandboxTransactionEvidence.status,'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED');
 assert.equal((await inventoryAccountRetention({...options(oldPath),sandboxReview:oldReview})).stores.api.creditReconciliation.sandboxCurrentReview.transactions,1);
 await assert.rejects(inventoryAccountRetention({...options(oldPath),sandboxReview:stale}),/Current sandbox retention checkpoint not confirmed/);
 await assert.rejects(inventoryAccountRetention({...options(f.path),sandboxReview:{...latest,sandboxCheckpoint:old}}),/Current sandbox retention checkpoint not confirmed/);
 await assert.rejects(inventoryAccountRetention({...options(f.path),sandboxReview:{...latest,providerEvidence:oldReview.providerEvidence}}),/Current sandbox retention checkpoint not confirmed/);
 const requestId='11111111-1111-4111-8111-111111111111',attest=(path,sandboxReview,role,privateKey)=>attestAccountRetentionInventory({...options(path),sandboxReview,role,privateKey,requestId});
 const firstReceipt=await attest(f.path,latest,'collector',collector.privateKey),secondReceipt=await attest(f.path,latest,'reviewer',reviewer.privateKey);assert.deepEqual(firstReceipt.body,secondReceipt.body);
 await assert.rejects(attest(oldPath,stale,'reviewer',reviewer.privateKey),/Current sandbox retention checkpoint not confirmed/);
 const cfg=join(f.root,'sandbox-retention.json'),cli=new URL('../../scripts/testlab-retention.mjs',import.meta.url);
 for(const [path,anchor,code] of [[f.path,latest,0],[oldPath,stale,1]]){
  await writeFile(cfg,JSON.stringify({...options(path),sandboxReview:anchor}),{mode:0o600});
  const run=spawnSync(process.execPath,[cli.pathname,cfg],{encoding:'utf8',timeout:10000});assert.equal(run.status,code,run.stderr);
  if(code)assert.match(run.stderr,/Current sandbox retention checkpoint not confirmed/);else assert.deepEqual(JSON.parse(run.stdout),accepted);
 }
 const {bindAccountDeletionInventory}=await import('../src/deletion-inventory-binding.js');
 const requestDatabase=join(f.root,'sandbox-retention-requests.sqlite'),resources=new ApiResources(requestDatabase),principal={tenantId:scope.tenantId,userId:subjectId,permissions:['account:erasure'],aal2:true};
 try{
  const pending=resources.requestAccountDeletion(principal,'sandbox-retention');
  const receipt=(role,privateKey)=>attestAccountRetentionInventory({...options(f.path),sandboxReview:latest,role,privateKey,requestId:pending.id});
  const review={collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey,collector:await receipt('collector',collector.privateKey),reviewer:await receipt('reviewer',reviewer.privateKey)};
  const bindingOptions={resources,principal,workspaceRoot:f.workspaceRoot,stores:{api:f.path},expectedRequestId:pending.id,review,sandboxReview:latest};
  await assert.rejects(bindAccountDeletionInventory({...bindingOptions,stores:{api:oldPath},sandboxReview:stale}),/Current sandbox retention checkpoint not confirmed/);
  const check=new DatabaseSync(requestDatabase,{readOnly:true});try{assert.equal(check.prepare('SELECT COUNT(*) AS n FROM api_account_deletion_bindings').get().n,0);}finally{check.close();}
  const bound=await bindAccountDeletionInventory(bindingOptions);assert.equal(bound.deletionAuthorized,false);assert.equal(bound.erasureExecuted,false);
  assert.deepEqual(bound.summary.creditReconciliation.sandboxCurrentReview,accepted.stores.api.creditReconciliation.sandboxCurrentReview);
  assert.deepEqual(await bindAccountDeletionInventory(bindingOptions),bound);
 }finally{resources.close();}
 assert.deepEqual(await readFile(f.path),before);assert.deepEqual(await readFile(oldPath),olderBefore);
});
