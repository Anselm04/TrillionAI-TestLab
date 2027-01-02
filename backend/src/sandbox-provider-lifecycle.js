import {createHash,verify} from 'node:crypto';
import {constants,lstatSync} from 'node:fs';
import {open} from 'node:fs/promises';
import {dirname} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {ApiResources} from './api-resources.js';
import {ExecutionCredits,validCreditQuantity} from './execution-credits.js';
import {requireProtectedDatabase} from './protected-config.js';

const id=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x);
const sandboxId=x=>id(x)&&x.startsWith('sandbox:');
const sha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===keys;
const hash=x=>createHash('sha256').update(x).digest('hex');
const keyDigest=k=>hash(k.export({type:'spki',format:'der'}));
const sandboxApplicationId=0x544c5350; // TLSP, dedicated disposable provider store
const flags={sandboxOnly:true,paymentExecuted:false,liveEntitlementGranted:false,settlementAuthorized:false,deploymentAuthorized:false};
function normalize(body){
 const kind=body?.kind,keys=kind==='RENEWAL'?'credit,entitlement,kind,mode,provider,receiptSha256,sandboxId,schemaVersion,tenantId,transactionId':
 kind==='TOPUP'?'credit,kind,mode,provider,receiptSha256,sandboxId,schemaVersion,tenantId,transactionId':
 kind==='PLAN_CHANGE'?'entitlement,kind,mode,provider,receiptSha256,sandboxId,schemaVersion,tenantId,transactionId':null;
 if(!keys||!exact(body,keys)||body.schemaVersion!==1||body.mode!=='DISPOSABLE_SANDBOX'||
 ![body.provider,body.tenantId,body.sandboxId].every(sandboxId)||!id(body.transactionId)||!sha(body.receiptSha256))throw Error('Invalid sandbox lifecycle statement');
 const out={schemaVersion:1,mode:body.mode,sandboxId:body.sandboxId,provider:body.provider,tenantId:body.tenantId,
  transactionId:body.transactionId,receiptSha256:body.receiptSha256,kind};
 if(kind!=='PLAN_CHANGE'){
  const c=body.credit;if(!exact(c,'eventId,units')||!id(c.eventId)||!validCreditQuantity(c.units))throw Error('Invalid lifecycle credit');
  out.credit={eventId:c.eventId,units:c.units};
 }
 if(kind!=='TOPUP'){
  const e=body.entitlement;
  if(!exact(e,'eventId,expires,generation,simultaneous,spendLimit')||!id(e.eventId)||!validCreditQuantity(e.generation)||
     !Number.isSafeInteger(e.expires)||e.expires<0||!validCreditQuantity(e.spendLimit)||!validCreditQuantity(e.simultaneous)||e.simultaneous>100||
     e.eventId===out.credit?.eventId)throw Error('Invalid lifecycle entitlement');
  out.entitlement={eventId:e.eventId,generation:e.generation,expires:e.expires,spendLimit:e.spendLimit,simultaneous:e.simultaneous};
 }
 return out;
}
const payload=body=>Buffer.from('TestLab disposable provider atomic lifecycle v1\0'+JSON.stringify(body));
export function sandboxProviderLifecyclePayload(body){return payload(normalize(body));}
function authenticate(envelope,scope,collectorKey,reviewerKey){
 if(!exact(envelope,'body,collectorSignature,reviewerSignature'))throw Error('Invalid lifecycle envelope');
 const body=normalize(envelope.body);
 if(body.sandboxId!==scope.sandboxId||body.provider!==scope.provider||body.tenantId!==scope.tenantId)throw Error('Sandbox lifecycle scope mismatch');
 for(const [key,sig] of [[collectorKey,envelope.collectorSignature],[reviewerKey,envelope.reviewerSignature]]){
  if(typeof sig!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(sig)||Buffer.from(sig,'base64').toString('base64')!==sig||
    !verify(null,payload(body),key,Buffer.from(sig,'base64')))throw Error('Sandbox lifecycle signature invalid');
 }
 return body;
}
function ledgerEvents(body){
 const result=[];
 if(body.entitlement){const {eventId,...rest}=body.entitlement;result.push({id:eventId,tenant:body.tenantId,kind:'ENTITLEMENT',...rest});}
 if(body.credit)result.push({id:body.credit.eventId,tenant:body.tenantId,kind:'CREDIT',units:body.credit.units});
 return result;
}
const normalizedEvent=({id,tenant,...contents})=>JSON.stringify(contents);
function canonicalCheckpoint(body){
 if(!exact(body,'historySha256,schemaVersion,scope,transactionCount')||body.schemaVersion!==1||!sha(body.historySha256)||!Number.isSafeInteger(body.transactionCount)||body.transactionCount<0||body.transactionCount>512||
 !exact(body.scope,'collectorKeySha256,provider,reviewerKeySha256,sandboxId,tenantId')||![body.scope.provider,body.scope.sandboxId,body.scope.tenantId].every(sandboxId)||!sha(body.scope.collectorKeySha256)||!sha(body.scope.reviewerKeySha256)||body.scope.collectorKeySha256===body.scope.reviewerKeySha256)throw Error('Invalid sandbox current checkpoint');
 const {sandboxId:instance,provider,tenantId,collectorKeySha256,reviewerKeySha256}=body.scope;
 return {schemaVersion:1,scope:{sandboxId:instance,provider,tenantId,collectorKeySha256,reviewerKeySha256},transactionCount:body.transactionCount,historySha256:body.historySha256};
}
export function sandboxCurrentCheckpointPayload(body){return Buffer.from('TestLab external current sandbox checkpoint v1\0'+JSON.stringify(canonicalCheckpoint(body)));}
function journalCheckpoint(scope,rows){
 return canonicalCheckpoint({schemaVersion:1,scope,transactionCount:rows.length,historySha256:hash(JSON.stringify(rows.map(r=>[r.transaction_id,r.digest,r.collector_signature,r.reviewer_signature])))});
}
function verifyCurrentCheckpoint(envelope,scope,rows,collectorKey,reviewerKey){
 if(!exact(envelope,'body,collectorSignature,reviewerSignature'))throw Error('Invalid sandbox current checkpoint envelope');
 const body=canonicalCheckpoint(envelope.body),payload=sandboxCurrentCheckpointPayload(body);
 for(const [key,sig] of [[collectorKey,envelope.collectorSignature],[reviewerKey,envelope.reviewerSignature]]){
  if(typeof sig!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(sig)||Buffer.from(sig,'base64').toString('base64')!==sig||!verify(null,payload,key,Buffer.from(sig,'base64')))throw Error('Sandbox current checkpoint signature invalid');
 }
 if(JSON.stringify(body)!==JSON.stringify(journalCheckpoint(scope,rows)))throw Error('External current sandbox checkpoint mismatch');
 return 'EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED';
}


// Dedicated offline sandbox only. Existing normal API/production databases
// are refused before any write. Both halves and the transaction identity
// use the actual execution-credit ledger in a single SQLite transaction.
export async function openSandboxProviderLifecycle({path,workspaceRoot,sandboxId:instance,provider,tenantId,collectorKey,reviewerKey}={}){
 if(![instance,provider,tenantId].every(sandboxId)||![collectorKey,reviewerKey].every(k=>k?.type==='public'&&k.asymmetricKeyType==='ed25519')||collectorKey.equals(reviewerKey))throw Error('Distinct pinned sandbox authorities and synthetic scope required');
 await requireProtectedDatabase(path,workspaceRoot);
 const scope={sandboxId:instance,provider,tenantId,collectorKeySha256:keyDigest(collectorKey),reviewerKeySha256:keyDigest(reviewerKey)};
 const marker=JSON.stringify(scope);
 let created=false;
 try{const f=await open(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);await f.close();created=true;}
 catch(e){if(e.code!=='EEXIST')throw e;}
 const identify=()=>{
  const f=lstatSync(path,{bigint:true}),d=lstatSync(dirname(path),{bigint:true});
  if(!f.isFile()||f.nlink!==1n||(f.mode&0o077n)!==0n||Number(f.uid)!==process.getuid?.()||
     !d.isDirectory()||(d.mode&0o077n)!==0n||Number(d.uid)!==process.getuid?.())throw Error('Protected sandbox store required');
  return [f.dev,f.ino,d.dev,d.ino].map(String).join(':');
 };
 const birth=identify();
 const safety=()=>{
  if(identify()!==birth)throw Error('Sandbox database identity changed');
  for(const suffix of ['-wal','-shm','-journal']){
   try{let f=lstatSync(path+suffix,{bigint:true});
    if(suffix==='-journal'&&f.isFile()&&f.nlink===0n&&(f.mode&0o077n)===0n&&Number(f.uid)===process.getuid?.())f=lstatSync(path+suffix,{bigint:true});
    if(suffix!=='-journal'||!f.isFile()||f.nlink!==1n||(f.mode&0o077n)!==0n||Number(f.uid)!==process.getuid?.())throw Error('Unsafe sandbox database sidecar');
   }catch(e){if(e.code!=='ENOENT')throw e;}
  }
 };
 safety();
 function enrolled(db){try{return db.prepare('SELECT value FROM api_provider_sandbox_enrollment WHERE id=1').get()?.value===marker;}catch{return false;}}
 if(!created){
  const readonly=new DatabaseSync(path,{readOnly:true});
  try{readonly.exec('PRAGMA busy_timeout=5000');if(!enrolled(readonly))throw Error('Not the enrolled disposable sandbox');}finally{readonly.close();}
 }else{
  // Same base schema as API admission, but this is a newly allocated
  // private file and no product/API endpoint is enabled.
  const api=new ApiResources(path);
  try{api.configureExecutionCredits(true);}finally{api.close();}
 }
 const db=new DatabaseSync(path);
 const tx=fn=>{
  safety();db.exec('BEGIN IMMEDIATE');
  try{const r=fn();safety();db.exec('COMMIT');return r;}
  catch(e){db.exec('ROLLBACK');throw e;}
 };
 try{
  db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;');
  if(created){
   if(db.prepare('PRAGMA journal_mode=DELETE').get().journal_mode!=='delete')throw Error('Rollback journal required');
   tx(()=>{
    db.exec(`CREATE TABLE api_provider_sandbox_enrollment(id INTEGER PRIMARY KEY CHECK(id=1),value TEXT NOT NULL) STRICT;
      CREATE TABLE api_provider_sandbox_transactions(transaction_id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,collector_signature TEXT NOT NULL,reviewer_signature TEXT NOT NULL) STRICT;
      CREATE TABLE api_provider_sandbox_events(event_id TEXT PRIMARY KEY,transaction_id TEXT NOT NULL,kind TEXT NOT NULL) STRICT;`);
    db.prepare('INSERT INTO api_provider_sandbox_enrollment VALUES(1,?)').run(marker);
    db.exec('PRAGMA application_id='+sandboxApplicationId);
   });
  }else if(db.prepare('PRAGMA journal_mode').get().journal_mode!=='delete')throw Error('Dedicated rollback sandbox required');
  if(!enrolled(db)||!db.prepare('SELECT 1 FROM api_credit_mode WHERE id=1').get())throw Error('Sandbox enrollment changed');
  for(const table of ['api_credit_accounts','api_credit_events','api_credit_jobs','api_credit_profile_bindings','api_provider_sandbox_transactions','api_provider_sandbox_events'])if(!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?").get(table))throw Error('Incomplete sandbox ledger schema');
 }catch(e){db.close();throw e;}
 const initialApplicationId=db.prepare('PRAGMA application_id').get().application_id;
 if(initialApplicationId!==0&&initialApplicationId!==sandboxApplicationId){db.close();throw Error('Sandbox database application identity mismatch');}
 const ledger=new ExecutionCredits(db);
 const prior=db.prepare('SELECT * FROM api_provider_sandbox_transactions WHERE transaction_id=?');
 const event=db.prepare('SELECT tenant,contents FROM api_credit_events WHERE id=?');
 const binding=db.prepare('SELECT transaction_id,kind FROM api_provider_sandbox_events WHERE event_id=?');
 const checkEnrollment=()=>{
  if(!enrolled(db)||db.prepare('PRAGMA application_id').get().application_id!==initialApplicationId||db.prepare('SELECT count(*) count FROM api_credit_mode').get().count!==1||!db.prepare('SELECT 1 FROM api_credit_mode WHERE id=1').get())throw Error('Sandbox enrollment or credit mode changed');
 };
 function verifyRecord(row){
  const body=authenticate({body:JSON.parse(row.body),collectorSignature:row.collector_signature,reviewerSignature:row.reviewer_signature},scope,collectorKey,reviewerKey);
  if(JSON.stringify(body)!==row.body||hash(payload(body))!==row.digest||body.transactionId!==row.transaction_id)throw Error('Sandbox transaction integrity mismatch');
  for(const expected of ledgerEvents(body)){
   const actual=event.get(expected.id),link=binding.get(expected.id);
   if(actual?.tenant!==scope.tenantId||actual.contents!==normalizedEvent(expected)||link?.transaction_id!==body.transactionId||link.kind!==expected.kind)throw Error('Sandbox transaction ledger mismatch');
  }
  return body;
 }
 // An enrolled sandbox has exactly one synthetic tenant, no product
 // execution jobs, and no usage refunds. Before returning usage or
 // accepting another transaction, rederive all accounting from its
 // complete bounded signed journal. Previous-row replays alone are
 // insufficient: an altered unrelated earlier row must fence new work.
 function checkOperationalIntegrity(checkpoint){
  checkEnrollment();
  const rows=db.prepare('SELECT * FROM api_provider_sandbox_transactions ORDER BY rowid LIMIT 513').all();
  if(rows.length>512)throw Error('Sandbox transaction budget');
  let count=0,balance=0n,latest=null;
  for(const row of rows){
   const body=verifyRecord(row);count+=ledgerEvents(body).length;
   if(body.entitlement){
    if(latest&&body.entitlement.generation<=latest.generation)throw Error('Sandbox entitlement history mismatch');
    latest=body.entitlement;
   }
   if(body.credit){if(!latest)throw Error('Sandbox credit before entitlement');balance+=BigInt(body.credit.units);}
   if(balance>1_000_000_000_000n)throw Error('Sandbox historical credit limit exceeded');
  }
  if(db.prepare('SELECT count(*) count FROM api_provider_sandbox_events').get().count!==count||
     db.prepare('SELECT count(*) count FROM api_credit_events').get().count!==count)throw Error('Unbound sandbox lifecycle evidence');
  for(const table of ['api_credit_jobs','api_credit_profile_bindings','api_execution_jobs','api_ownership','api_run_reservations']){
   if(db.prepare('SELECT 1 FROM '+table+' LIMIT 1').get())throw Error('Unexpected ordinary API activity in sandbox');
  }
  const accounts=db.prepare('SELECT tenant,generation,expires,spend_limit,simultaneous,balance,held,spent FROM api_credit_accounts LIMIT 2').all();
  if(!latest){if(accounts.length)throw Error('Sandbox account without signed entitlement');}
  else{
   const [a]=accounts;
   if(accounts.length!==1||a.tenant!==scope.tenantId||a.generation!==latest.generation||a.expires!==latest.expires||a.spend_limit!==latest.spendLimit||
      a.simultaneous!==latest.simultaneous||!Number.isSafeInteger(a.balance)||BigInt(a.balance)!==balance||a.held!==0||a.spent!==0)throw Error('Sandbox account counters or entitlement mismatch');
  }
  const rollbackQualification=checkpoint===undefined?'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED':verifyCurrentCheckpoint(checkpoint,scope,rows,collectorKey,reviewerKey);
  return {transactions:rows.length,events:count,body:journalCheckpoint(scope,rows),rollbackQualification};
 }
 return Object.freeze({
  apply(envelope,options={}){
   if(!options||!['','checkpoint'].includes(Object.keys(options).sort().join(',')))throw Error('Invalid sandbox transaction options');
   const body=authenticate(envelope,scope,collectorKey,reviewerKey),digest=hash(payload(body));
   return tx(()=>{
    const priorState=checkOperationalIntegrity(options.checkpoint);
    const checkpointFields=options.checkpoint===undefined?{}:{preStateRollbackQualification:priorState.rollbackQualification};
    const previous=prior.get(body.transactionId);
    if(previous){
     verifyRecord(previous);
     if(previous.digest!==digest)throw Error('Conflicting sandbox transaction');
     return {status:'IDEMPOTENT',transactionSha256:digest,...checkpointFields,...flags};
    }
    if(db.prepare('SELECT count(*) count FROM api_provider_sandbox_transactions').get().count>=512)throw Error('Sandbox transaction budget');
    const events=ledgerEvents(body);
    if(events.some(e=>event.get(e.id)||binding.get(e.id)))throw Error('Existing unbound or reused lifecycle event');
    // Entitlement first, credit second; a stale plan, amount overflow,
    // or any failure after either write rolls back both and the binding.
    for(const e of events){
     if(!ledger.apply(e))throw Error('Unexpected lifecycle event replay');
     db.prepare('INSERT INTO api_provider_sandbox_events VALUES(?,?,?)').run(e.id,body.transactionId,e.kind);
    }
    db.prepare('INSERT INTO api_provider_sandbox_transactions VALUES(?,?,?,?,?)').run(body.transactionId,JSON.stringify(body),digest,envelope.collectorSignature,envelope.reviewerSignature);
    const next=checkOperationalIntegrity();
    return {status:'ATOMICALLY_RECORDED',transactionSha256:digest,...checkpointFields,...(options.checkpoint===undefined?{}:{observedNextCheckpoint:next.body,postStateRollbackQualification:'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED'}),...flags};
   });
  },
  usage(now=Date.now(),options={}){
   if(!options||!['','checkpoint'].includes(Object.keys(options).sort().join(',')))throw Error('Invalid sandbox usage options');
   return tx(()=>{const state=checkOperationalIntegrity(options.checkpoint),usage=ledger.usage(tenantId,now);return options.checkpoint===undefined||usage===null?usage:{...usage,rollbackQualification:state.rollbackQualification};});
  },
  checkpoint(){return tx(()=>({status:'LOCAL_CHECKPOINT_OBSERVED',body:checkOperationalIntegrity().body,rollbackQualification:'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED',...flags}));},
  audit(options={}){
   if(!options||!['','checkpoint'].includes(Object.keys(options).sort().join(',')))throw Error('Invalid sandbox audit options');
   return tx(()=>{const {transactions,events,rollbackQualification}=checkOperationalIntegrity(options.checkpoint);return {status:'ATOMIC_JOURNAL_MATCHED',transactions,events,...(options.checkpoint===undefined?{}:{rollbackQualification}),...flags};});
  },
  close(){db.close();},
 });
}

// Called only on the same inactive snapshot as the existing reviewed
// provider statement comparison. It never writes, and never returns raw
// transaction records. Legacy ledgers have no enrolled sandbox marker.
export function inspectSandboxLifecyclePairing(db,{tenantId,providerEvidence,sandboxCheckpoint}={}){
 // A partial sandbox schema is not a legacy ledger. Signed credit-only
 // statements cannot omit entitlement and transaction pairing on this store.
 const tables=db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('api_provider_sandbox_enrollment','api_provider_sandbox_transactions','api_provider_sandbox_events')").all();
 const mismatch=()=>({status:'SANDBOX_TRANSACTION_PAIRING_MISMATCH',...flags});
 // Synthetic sandbox prefixes are reserved for this enrolled format.
 // Even total stripping of its tables cannot downgrade it to legacy.
 if(tables.length===0)return sandboxCheckpoint!==undefined||db.prepare('PRAGMA application_id').get().application_id===sandboxApplicationId||sandboxId(tenantId)||sandboxId(providerEvidence?.expectedProvider)?mismatch():undefined;
 if(tables.length!==3)return mismatch();
 if(providerEvidence!==undefined&&providerEvidence?.body?.schemaVersion!==2)return mismatch();
 try{
  const scope=JSON.parse(db.prepare('SELECT value FROM api_provider_sandbox_enrollment WHERE id=1').get().value);
  if(!exact(scope,'collectorKeySha256,provider,reviewerKeySha256,sandboxId,tenantId')||
     ![scope.sandboxId,scope.tenantId,scope.provider].every(sandboxId)||scope.tenantId!==tenantId||
     !sha(scope.collectorKeySha256)||!sha(scope.reviewerKeySha256)||scope.collectorKeySha256===scope.reviewerKeySha256)return mismatch();
  const reviewed=providerEvidence!==undefined;
  if(sandboxCheckpoint!==undefined&&!reviewed)return mismatch();
  const {collectorKey,reviewerKey,body:statement}=providerEvidence??{};
  if(reviewed&&(scope.provider!==statement.provider||
     ![collectorKey,reviewerKey].every(k=>k?.type==='public'&&k.asymmetricKeyType==='ed25519')||collectorKey.equals(reviewerKey)||
     scope.collectorKeySha256!==keyDigest(collectorKey)||scope.reviewerKeySha256!==keyDigest(reviewerKey)))return mismatch();
  const rows=db.prepare('SELECT * FROM api_provider_sandbox_transactions ORDER BY rowid LIMIT 513').all();
  if(rows.length>512||(reviewed&&rows.length!==statement.entries.length))return mismatch();
  const byTransaction=reviewed?new Map(statement.entries.map(entry=>[entry.transactionId,entry])):null;
  const event=db.prepare('SELECT tenant,contents FROM api_credit_events WHERE id=?');
  const binding=db.prepare('SELECT transaction_id,kind FROM api_provider_sandbox_events WHERE event_id=?');
  let count=0;
  for(const row of rows){
   // Local restoration must reject structural drift even without enrolled
   // public keys. Signature syntax and digest/link consistency are not
   // authority verification: never promote the local result to reviewed.
   const envelope={body:JSON.parse(row.body),collectorSignature:row.collector_signature,reviewerSignature:row.reviewer_signature};
   const body=reviewed?authenticate(envelope,scope,collectorKey,reviewerKey):normalize(envelope.body);
   if(body.sandboxId!==scope.sandboxId||body.provider!==scope.provider||body.tenantId!==scope.tenantId||
      ![envelope.collectorSignature,envelope.reviewerSignature].every(sig=>typeof sig==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(sig)&&Buffer.from(sig,'base64').toString('base64')===sig)||
      row.body!==JSON.stringify(body)||row.digest!==hash(payload(body))||row.transaction_id!==body.transactionId)return mismatch();
   if(reviewed){
    const entry=byTransaction.get(body.transactionId);
    if(!entry||entry.kind!==body.kind)return mismatch();
    for(const part of ['credit','entitlement']){
     if(Boolean(entry[part])!==Boolean(body[part]))return mismatch();
     if(body[part]&&Object.keys(body[part]).some(key=>entry[part][key]!==body[part][key]))return mismatch();
    }
   }
   for(const expected of ledgerEvents(body)){
    const actual=event.get(expected.id),link=binding.get(expected.id);
    if(actual?.tenant!==tenantId||actual.contents!==normalizedEvent(expected)||link?.transaction_id!==body.transactionId||link.kind!==expected.kind)return mismatch();
    count++;
   }
  }
  if(db.prepare('SELECT count(*) count FROM api_provider_sandbox_events').get().count!==count||
     db.prepare("SELECT count(*) count FROM api_credit_events WHERE json_extract(contents,'$.kind') IN ('CREDIT','ENTITLEMENT')").get().count!==count)return mismatch();
  const rollbackQualification=sandboxCheckpoint===undefined?undefined:verifyCurrentCheckpoint(sandboxCheckpoint,scope,rows,collectorKey,reviewerKey);
  return reviewed?{status:'MATCHED_ATOMIC_SANDBOX_TRANSACTION_JOURNAL',transactions:rows.length,events:count,...(rollbackQualification?{rollbackQualification}:{}),...flags}:{status:'SANDBOX_TRANSACTION_PAIRING_REVIEW_REQUIRED',...flags};
 }catch{return mismatch();}
}
