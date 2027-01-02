import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {readInactiveDatabase} from './interrupted-recovery.js';
import {observeProtectedRestorationSet} from './protected-restoration-set.js';
import {inspectSubmissionReservationAccounting} from './submission-admission.js';
import {inspectHcieReservationAccounting} from './hcie-run-admission.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const scopePattern=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const names=['hcie','submissions'];
const sig=/^[A-Za-z0-9+/]{86}==$/;
const keyDigest=k=>hash(k.export({type:'spki',format:'der'}));
const flags={authorityToRelease:false,deletionAuthorized:false,deploymentAuthorized:false};
function keys(collector,reviewer){
 if(collector?.type!=='public'||reviewer?.type!=='public'||collector.asymmetricKeyType!=='ed25519'||reviewer.asymmetricKeyType!=='ed25519'||keyDigest(collector)===keyDigest(reviewer))throw Error('Distinct reservation checkpoint authority required');
}
function publicKey(pem){if(typeof pem!=='string'||pem.length>4096||!pem.startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Protected reservation checkpoint public key required');return createPublicKey(pem);}
function projection(body){
 if(!exact(body,'collectorKeySha256,generation,reviewerKeySha256,schemaVersion,scopeId,stores')||body.schemaVersion!==1||typeof body.scopeId!=='string'||!scopePattern.test(body.scopeId)||!Number.isSafeInteger(body.generation)||body.generation<1||!sha.test(body.collectorKeySha256??'')||!sha.test(body.reviewerKeySha256??'')||body.collectorKeySha256===body.reviewerKeySha256||
 !body.stores||typeof body.stores!=='object'||Array.isArray(body.stores)||!Object.keys(body.stores).length||Object.keys(body.stores).some(n=>!names.includes(n)))throw Error('Invalid reservation checkpoint body');
 const stores={};
 for(const n of names)if(Object.hasOwn(body.stores,n)){
  const r=body.stores[n];
  if(!exact(r,'count,policySha256,rowsSha256')||!Number.isSafeInteger(r.count)||r.count<0||!sha.test(r.policySha256??'')||!sha.test(r.rowsSha256??''))throw Error('Invalid reservation checkpoint projection');
  stores[n]={count:r.count,policySha256:r.policySha256,rowsSha256:r.rowsSha256};
 }
 return {schemaVersion:1,scopeId:body.scopeId,generation:body.generation,collectorKeySha256:body.collectorKeySha256,reviewerKeySha256:body.reviewerKeySha256,stores};
}
export function reservationCheckpointDigest(body){return hash(JSON.stringify(projection(body)));}
export function reservationCheckpointPayload(body){return Buffer.from('TestLab external current reservation checkpoint v1\0'+JSON.stringify(projection(body)));}
export function reservationLogicalCheckpoint(database,name){
 if(!names.includes(name))throw Error('Unknown reservation store');
 const matched=name==='submissions'?inspectSubmissionReservationAccounting(database):inspectHcieReservationAccounting(database);
 if(matched.status!=='MATCHED')throw Error('Evidence reservation accounting unconfirmed');
 const policy=database.prepare('SELECT policy FROM '+(name==='submissions'?'submission_policy':'hcie_run_budget')+' WHERE id=1').get().policy;
 const sql=name==='submissions'?'SELECT id,tenant,revision,bytes,files,state,created,staged_id FROM submissions ORDER BY id COLLATE BINARY':'SELECT r.run_id,r.tenant,r.coordinator_path,r.binding,r.source_bytes,r.tasks,r.workers,s.bytes AS storage_bytes FROM hcie_runs r LEFT JOIN hcie_run_storage s ON s.run_id=r.run_id ORDER BY r.run_id COLLATE BINARY';
 const h=createHash('sha256');let count=0;
 for(const row of database.prepare(sql).iterate()){h.update(JSON.stringify(row)+'\n');if(++count>1000000)throw Error('Evidence reservation checkpoint row budget');}
 return {count,policySha256:hash(policy),rowsSha256:h.digest('hex')};
}
// Independently observe an inactive logical reservation state without
// trusting filesystem timestamps as currency or editing either ledger.
export async function observeInactiveReservationCheckpoint({stores,workspaceRoot,scopeId,generation,collectorPublicKey,reviewerPublicKey}={}){
 keys(collectorPublicKey,reviewerPublicKey);
 if(typeof scopeId!=='string'||!scopePattern.test(scopeId)||!Number.isSafeInteger(generation)||generation<1||!stores||Array.isArray(stores)||typeof stores!=='object'||!Object.keys(stores).length||Object.keys(stores).some(k=>!names.includes(k)))throw Error('Invalid reservation checkpoint enrollment');
 const selected={...stores},before=await observeProtectedRestorationSet(selected,workspaceRoot),logical={};
 for(const name of names)if(Object.hasOwn(selected,name))logical[name]=await readInactiveDatabase(selected[name],workspaceRoot,db=>reservationLogicalCheckpoint(db,name),{temporarySnapshot:true});
 const after=await observeProtectedRestorationSet(selected,workspaceRoot);
 if(JSON.stringify(before)!==JSON.stringify(after))throw Error('Reservation checkpoint stores changed during observation');
 const body=projection({schemaVersion:1,scopeId,generation,collectorKeySha256:keyDigest(collectorPublicKey),reviewerKeySha256:keyDigest(reviewerPublicKey),stores:logical});
 return {status:'RESERVATION_CHECKPOINT_OBSERVED',body,checkpointSha256:reservationCheckpointDigest(body),rollbackQualification:'LOCAL_ONLY_NOT_CURRENT_AUTHORITY',...flags};
}
export async function attestInactiveReservationCheckpoint({role,privateKey,collectorPublicKey,reviewerPublicKey,...input}={}){
 keys(collectorPublicKey,reviewerPublicKey);
 const expected=role==='collector'?collectorPublicKey:role==='reviewer'?reviewerPublicKey:null;
 if(!expected||privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519'||keyDigest(createPublicKey(privateKey))!==keyDigest(expected))throw Error('Invalid reservation checkpoint signer');
 const observed=await observeInactiveReservationCheckpoint({...input,collectorPublicKey,reviewerPublicKey});
 return {body:observed.body,signature:sign(null,reservationCheckpointPayload(observed.body),privateKey).toString('base64')};
}
export function verifyCurrentReservationAuthority(config,logical){
 if(!exact(config,'collectorPublicKeyPem,envelope,expectedCheckpointSha256,expectedGeneration,reviewerPublicKeyPem,scopeId')||typeof config.scopeId!=='string'||!scopePattern.test(config.scopeId)||!Number.isSafeInteger(config.expectedGeneration)||config.expectedGeneration<1||!sha.test(config.expectedCheckpointSha256??'')||!exact(config.envelope,'body,collectorSignature,reviewerSignature'))throw Error('Pinned external current reservation authority required');
 const collector=publicKey(config.collectorPublicKeyPem),reviewer=publicKey(config.reviewerPublicKeyPem);keys(collector,reviewer);
 const body=projection(config.envelope.body),payload=reservationCheckpointPayload(body);
 if(body.scopeId!==config.scopeId||body.generation!==config.expectedGeneration||reservationCheckpointDigest(body)!==config.expectedCheckpointSha256||body.collectorKeySha256!==keyDigest(collector)||body.reviewerKeySha256!==keyDigest(reviewer))throw Error('External current reservation checkpoint mismatch');
 for(const [field,key] of [['collectorSignature',collector],['reviewerSignature',reviewer]]){
  const value=config.envelope[field];if(typeof value!=='string'||!sig.test(value)||Buffer.from(value,'base64').toString('base64')!==value||!verify(null,payload,key,Buffer.from(value,'base64')))throw Error('External reservation checkpoint signature invalid');
 }
 const observed=projection({...body,stores:logical});
 if(JSON.stringify(observed)!==JSON.stringify(body))throw Error('External current reservation checkpoint mismatch');
 return {status:'EXTERNAL_CURRENT_RESERVATION_CHECKPOINT_MATCHED',checkpointSha256:config.expectedCheckpointSha256,generation:body.generation,scopeSha256:hash(body.scopeId),stores:Object.keys(body.stores),...flags};
}
