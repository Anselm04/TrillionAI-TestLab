import {createHash,verify} from 'node:crypto';
import {constants,lstatSync} from 'node:fs';
import {open} from 'node:fs/promises';
import {dirname,isAbsolute} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {languageRequirementTrace} from './language-requirement-trace.js';
import {requireProtectedDatabase} from './protected-config.js';

const sha=/^[a-f0-9]{64}$/;
const identifier=/^[a-zA-Z0-9][a-zA-Z0-9._:+-]{0,127}$/;
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===keys;
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const signature=/^[A-Za-z0-9+/]{86}==$/;
const applicationId=0x544c4147;
const flags={executionAuthorized:false,customerExecutionAuthorized:false,productionReady:false,deploymentAuthorized:false};
const view=(status,extra={})=>({status,...extra,...flags});

function normalize(body){
 if(!exact(body,'configurationSha256,dependencyManifest,generation,implementationSha256,languageId,profileId,revisionSha256,schemaVersion,scope,state,toolchainSha256')||
    body.schemaVersion!==1||typeof body.languageId!=='string'||typeof body.profileId!=='string'||!identifier.test(body.profileId)||
    !Number.isSafeInteger(body.generation)||body.generation<1||!['ACTIVE','REVOKED'].includes(body.state)||
    !['STATIC_ANALYSIS_ONLY','ISOLATED_TRUSTED_FIXTURE_ONLY'].includes(body.scope)||
    ['configurationSha256','implementationSha256','revisionSha256','toolchainSha256'].some(k=>typeof body[k]!=='string'||!sha.test(body[k]))||
    !Array.isArray(body.dependencyManifest)||body.dependencyManifest.length<1||body.dependencyManifest.length>32)throw Error('Invalid adapter governance manifest');
 const [language]=languageRequirementTrace({languageId:body.languageId}).languages;
 const allowed=body.scope==='STATIC_ANALYSIS_ONLY'?['LANG-02','LANG-03','LANG-05','LANG-06','LANG-07','LANG-08','LANG-10','LANG-26','LANG-27']:['LANG-04','LANG-16','LANG-31','LANG-32'];
 if(!language.requirements.some(row=>allowed.includes(row.id)&&row.evidence.some(e=>e.profileId===body.profileId)))throw Error('Unknown adapter for declared scope');
 const names=new Set();
 const dependencyManifest=body.dependencyManifest.map(entry=>{
  if(!exact(entry,'name,sha256')||typeof entry.name!=='string'||!identifier.test(entry.name)||names.has(entry.name)||typeof entry.sha256!=='string'||!sha.test(entry.sha256))throw Error('Invalid or duplicate declared dependency');
  names.add(entry.name);return {name:entry.name,sha256:entry.sha256};
 }).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
 return {schemaVersion:1,languageId:body.languageId,profileId:body.profileId,generation:body.generation,state:body.state,
  revisionSha256:body.revisionSha256,implementationSha256:body.implementationSha256,configurationSha256:body.configurationSha256,
  toolchainSha256:body.toolchainSha256,dependencyManifest,scope:body.scope};
}
const payload=body=>Buffer.from('TestLab language adapter governance v1\0'+JSON.stringify(body));
export function adapterGovernancePayload(body){return payload(normalize(body));}
const artifactFingerprint=({generation,state,revisionSha256,...pins})=>digest(pins);
const revocationScope=({generation,state,...rest})=>digest(rest);

function verifyEnvelope(envelope,operator,reviewer){
 if(!exact(envelope,'body,operatorSignature,reviewerSignature'))throw Error('Invalid signed adapter envelope');
 const body=normalize(envelope.body),bytes=payload(body);
 for(const [key,sig] of [[operator,envelope.operatorSignature],[reviewer,envelope.reviewerSignature]]){
  if(typeof sig!=='string'||!signature.test(sig)||Buffer.from(sig,'base64').toString('base64')!==sig||!verify(null,bytes,key,Buffer.from(sig,'base64')))throw Error('Adapter signature invalid');
 }
 return body;
}

/** Protected operator/reviewer evidence custody. An active signed manifest
 * matches an enrolled policy only; it does not prove actual toolchain
 * dependencies or grant permission to dispatch any adapter. */
export async function openLanguageAdapterGovernance({path,workspaceRoot,operatorPublicKey,reviewerPublicKey}={}){
 if(![operatorPublicKey,reviewerPublicKey].every(key=>key?.type==='public'&&key.asymmetricKeyType==='ed25519')||operatorPublicKey.equals(reviewerPublicKey))throw Error('Distinct pinned operator and reviewer keys required');
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute protected adapter store required');
 await requireProtectedDatabase(path,workspaceRoot);
 try{const f=await open(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);await f.close();}
 catch(error){if(error.code!=='EEXIST')throw error;}
 const identity=()=>{
  const file=lstatSync(path,{bigint:true}),parent=lstatSync(dirname(path),{bigint:true});
  if(!file.isFile()||file.nlink!==1n||(file.mode&0o077n)!==0n||Number(file.uid)!==process.getuid?.()||
   !parent.isDirectory()||(parent.mode&0o077n)!==0n||Number(parent.uid)!==process.getuid?.())throw Error('Private adapter governance store required');
  return [file.dev,file.ino,parent.dev,parent.ino].map(String).join(':');
 };
 const birth=identity();
 const check=()=>{
  if(identity()!==birth)throw Error('Adapter governance store identity changed');
  const privateFile=f=>f.isFile()&&(f.mode&0o077n)===0n&&Number(f.uid)===process.getuid?.();
  for(const suffix of ['-journal','-wal','-shm']){
   try{
    let f=lstatSync(path+suffix,{bigint:true});
    if(suffix==='-journal'&&privateFile(f)&&f.nlink===0n)f=lstatSync(path+suffix,{bigint:true});
    if(suffix!=='-journal'||!privateFile(f)||f.nlink!==1n)throw Error('Unsafe adapter governance sidecar');
   }catch(error){if(error.code!=='ENOENT')throw error;}
  }
 };
 check();
 const db=new DatabaseSync(path);
 function tx(fn){
  check();db.exec('BEGIN IMMEDIATE');
  try{const result=fn();check();db.exec('COMMIT');return result;}
  catch(error){db.exec('ROLLBACK');throw error;}
 }
 try{
  db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;');
  if(db.prepare('PRAGMA journal_mode').get().journal_mode!=='delete')throw Error('Dedicated rollback adapter governance store required');
  tx(()=>{
   const app=db.prepare('PRAGMA application_id').get().application_id,version=db.prepare('PRAGMA user_version').get().user_version;
   if(app===applicationId&&version===1)return;
   if(app!==0||version!==0||db.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get())throw Error('Dedicated adapter governance database required');
   db.exec(`PRAGMA application_id=${applicationId}; PRAGMA user_version=1;
    CREATE TABLE adapter_governance_history(
     language TEXT NOT NULL,profile TEXT NOT NULL,generation INTEGER NOT NULL,state TEXT NOT NULL,
     fingerprint TEXT NOT NULL,body TEXT NOT NULL,body_sha TEXT NOT NULL,operator_signature TEXT NOT NULL,reviewer_signature TEXT NOT NULL,
     PRIMARY KEY(language,profile,generation)) STRICT;
    CREATE INDEX adapter_revocations ON adapter_governance_history(language,profile,fingerprint) WHERE state='REVOKED';`);
  });
 }catch(error){db.close();throw error;}
 const latest=db.prepare('SELECT * FROM adapter_governance_history WHERE language=? AND profile=? ORDER BY generation DESC LIMIT 1');
 const revoked=db.prepare("SELECT 1 FROM adapter_governance_history WHERE language=? AND profile=? AND fingerprint=? AND state='REVOKED' LIMIT 1");
 const insert=db.prepare('INSERT INTO adapter_governance_history VALUES (?,?,?,?,?,?,?,?,?)');
 function authentic(row){
  if(!row)return null;
  const body=verifyEnvelope({body:JSON.parse(row.body),operatorSignature:row.operator_signature,reviewerSignature:row.reviewer_signature},operatorPublicKey,reviewerPublicKey);
  if(digest(body)!==row.body_sha||JSON.stringify(body)!==row.body||body.languageId!==row.language||body.profileId!==row.profile||
     body.generation!==row.generation||body.state!==row.state||artifactFingerprint(body)!==row.fingerprint)throw Error('Adapter governance evidence changed');
  return body;
 }
 return Object.freeze({
  reviewerIdentity(){return createHash('sha256').update(reviewerPublicKey.export({type:'spki',format:'der'})).digest('hex');},
  apply(envelope){
   const body=verifyEnvelope(envelope,operatorPublicKey,reviewerPublicKey);
   return tx(()=>{
    const key=[body.languageId,body.profileId],row=latest.get(...key),prior=authentic(row);
    if(prior?.generation===body.generation){
     if(digest(body)!==digest(prior))throw Error('Conflicting adapter generation');
     return view('IDEMPOTENT',{manifestSha256:digest(body),generation:body.generation});
    }
    if(body.generation!==(prior?.generation??0)+1)throw Error('Stale or skipped adapter generation');
    const fingerprint=artifactFingerprint(body);
    if(body.state==='REVOKED'){
     if(prior?.state!=='ACTIVE'||revocationScope(prior)!==revocationScope(body))throw Error('Revocation scope mismatch');
    }else if(revoked.get(...key,fingerprint))throw Error('Previously revoked artifact cannot be reenrolled');
    insert.run(...key,body.generation,body.state,fingerprint,JSON.stringify(body),digest(body),envelope.operatorSignature,envelope.reviewerSignature);
    return view(body.state==='ACTIVE'?'REGISTERED':'REVOKED',{manifestSha256:digest(body),generation:body.generation});
   });
  },
  assess(expected){
   const body=normalize(expected);
   return tx(()=>{
    const prior=authentic(latest.get(body.languageId,body.profileId));
    if(!prior)return view('NOT_ENROLLED');
    if(prior.state==='REVOKED')return view('REVOKED',{generation:prior.generation});
    if(digest(prior)!==digest(body))return view('STALE_OR_CHANGED',{generation:prior.generation});
    return view('MATCHED_ACTIVE_MANIFEST',{generation:prior.generation,manifestSha256:digest(prior)});
   });
  },
  close(){db.close();},
 });
}
